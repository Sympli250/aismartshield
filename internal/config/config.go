// Package config loads the policy file of AI Smart Shield.
package config

import (
	"fmt"
	"net/url"
	"os"
	"path"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/Sympli250/aismartshield/internal/detect"
)

// Action is what the proxy does with a detected value.
type Action string

const (
	Log          Action = "log"          // let through, record the event
	Mask         Action = "mask"         // replace for good, no restoration
	Pseudonymize Action = "pseudonymize" // replace by a token, restore in the answer
	Route        Action = "route"        // send the request to the sovereign model
	Block        Action = "block"        // refuse the request
)

// Rule gives the action for one category, optionally by hosting zone of the
// target model. In YAML it is either an action or a map of zone to action,
// where the key "default" covers every other zone.
type Rule map[string]Action

func (r *Rule) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*r = Rule{"default": Action(n.Value)}
		return nil
	}
	m := map[string]Action{}
	if err := n.Decode(&m); err != nil {
		return err
	}
	*r = m
	return nil
}

// For returns the action of the rule in a zone.
func (r Rule) For(zone string) Action {
	if a, ok := r[zone]; ok {
		return a
	}
	if a, ok := r["default"]; ok {
		return a
	}
	return Log
}

// Policy is the set of rules of an organisation.
type Policy struct {
	Rules      map[string]Rule `yaml:"rules"`
	Dictionary []string        `yaml:"dictionary"`
}

// Action returns what to do with a category in a zone. A category without a
// rule is logged.
func (p *Policy) Action(t detect.Type, zone string) Action {
	if r, ok := p.Rules[string(t)]; ok {
		return r.For(zone)
	}
	return Log
}

// Zone maps model names to a hosting zone. Patterns use * as a wildcard.
type Zone struct {
	Zone   string   `yaml:"zone"`
	Models []string `yaml:"models"`
}

// Instance is a caller of the proxy with its own upstream and policy.
type Instance struct {
	Upstream string `yaml:"upstream"`
	Policy   string `yaml:"policy"`
}

// Config is the whole policy file.
type Config struct {
	Listen          string               `yaml:"listen"`
	Upstream        string               `yaml:"upstream"`
	FailMode        string               `yaml:"fail_mode"` // closed or open
	MinScore        float64              `yaml:"min_score"`
	MaxBodyMB       int                  `yaml:"max_body_mb"`
	UserHeaders     []string             `yaml:"user_headers"`
	InstanceHeaders []string             `yaml:"instance_headers"`
	Zones           []Zone               `yaml:"zones"`
	DefaultZone     string               `yaml:"default_zone"`
	SovereignModel  string               `yaml:"sovereign_model"`
	PseudonymHint   *bool                `yaml:"pseudonym_hint"`
	Policies        map[string]*Policy   `yaml:"policies"`
	Instances       map[string]*Instance `yaml:"instances"`
}

// Load reads the file at path, applies the environment (AISS_LISTEN,
// AISS_UPSTREAM) and validates the result.
func Load(file string) (*Config, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse builds a configuration from YAML.
func Parse(data []byte) (*Config, error) {
	c := &Config{}
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("politique illisible : %w", err)
	}
	if v := os.Getenv("AISS_LISTEN"); v != "" {
		c.Listen = v
	}
	if v := os.Getenv("AISS_UPSTREAM"); v != "" {
		c.Upstream = v
	}
	if c.Listen == "" {
		c.Listen = ":4100"
	}
	if c.FailMode == "" {
		c.FailMode = "closed"
	}
	if c.MinScore == 0 {
		c.MinScore = 0.6
	}
	if c.MaxBodyMB == 0 {
		c.MaxBodyMB = 32
	}
	if c.DefaultZone == "" {
		c.DefaultZone = "hors_ue"
	}
	if len(c.UserHeaders) == 0 {
		c.UserHeaders = []string{"X-AISS-User"}
	}
	if len(c.InstanceHeaders) == 0 {
		c.InstanceHeaders = []string{"X-AISS-Instance"}
	}
	return c, c.validate()
}

func (c *Config) validate() error {
	if c.FailMode != "closed" && c.FailMode != "open" {
		return fmt.Errorf("fail_mode : « %s » inconnu (closed ou open)", c.FailMode)
	}
	if err := checkURL("upstream", c.Upstream); err != nil {
		return err
	}
	if c.Policies["default"] == nil {
		return fmt.Errorf("policies : la politique « default » est obligatoire")
	}
	for name, p := range c.Policies {
		if p == nil {
			return fmt.Errorf("policies.%s : vide", name)
		}
		for cat, rule := range p.Rules {
			if !detect.Known(cat) {
				return fmt.Errorf("policies.%s : catégorie « %s » inconnue", name, cat)
			}
			for zone, a := range rule {
				switch a {
				case Log, Mask, Pseudonymize, Block:
				case Route:
					if c.SovereignModel == "" {
						return fmt.Errorf("policies.%s.%s : l'action route demande sovereign_model", name, cat)
					}
				default:
					return fmt.Errorf("policies.%s.%s.%s : action « %s » inconnue", name, cat, zone, a)
				}
			}
		}
	}
	for name, in := range c.Instances {
		if in == nil {
			return fmt.Errorf("instances.%s : vide", name)
		}
		if in.Policy != "" && c.Policies[in.Policy] == nil {
			return fmt.Errorf("instances.%s : politique « %s » inconnue", name, in.Policy)
		}
		if in.Upstream != "" {
			if err := checkURL("instances."+name+".upstream", in.Upstream); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkURL(field, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("%s : URL http(s) attendue, reçu « %s »", field, raw)
	}
	return nil
}

// ZoneOf returns the hosting zone of a model.
func (c *Config) ZoneOf(model string) string {
	for _, z := range c.Zones {
		for _, pat := range z.Models {
			if ok, _ := path.Match(pat, model); ok {
				return z.Zone
			}
		}
	}
	return c.DefaultZone
}

// Hint reports whether the proxy tells the model to copy tokens unchanged.
func (c *Config) Hint() bool { return c.PseudonymHint == nil || *c.PseudonymHint }
