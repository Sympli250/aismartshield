// Package config loads the policy file of AI Smart Shield.
package config

import (
	"fmt"
	"net/url"
	"os"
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

// For returns the action of the rule in a zone. A rule that names zones but
// neither this one nor "default" fails closed: the strictest action it lists
// applies, so a missing key can never relax a block into a log.
func (r Rule) For(zone string) Action {
	if a, ok := r[zone]; ok {
		return a
	}
	if a, ok := r["default"]; ok {
		return a
	}
	strict := Log
	for _, a := range r {
		strict = Stricter(strict, a)
	}
	return strict
}

// rank orders the actions from the most permissive to the strictest. Route
// sends the request elsewhere but lets the value through, so it ranks below
// the actions that change or stop the value.
var rank = map[Action]int{Log: 0, Route: 1, Pseudonymize: 2, Mask: 3, Block: 4}

// Stricter returns the stricter of two actions.
func Stricter(a, b Action) Action {
	if rank[b] > rank[a] {
		return b
	}
	return a
}

// Rank exposes the strictness of an action (higher is stricter).
func Rank(a Action) int { return rank[a] }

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
	// KeyEnv names an environment variable holding the key this instance
	// must present in X-AISS-Instance-Key. Without it, the instance header
	// alone selects the policy: expose the proxy to trusted callers only.
	KeyEnv string `yaml:"key_env"`
	key    string
}

// Key returns the key the instance must present, or "" if none.
func (i *Instance) Key() string { return i.key }

// Modes of the proxy.
const (
	Audit   = "audit"   // evaluate and journal the policy, change nothing
	Enforce = "enforce" // apply the policy: mask, pseudonymise, route, block
)

// Journal tunes how events are kept in memory and written out in batches.
type Journal struct {
	Stdout          *bool   `yaml:"stdout"`           // JSON lines on standard output (default true)
	FlushSeconds    float64 `yaml:"flush_seconds"`    // longest wait before a write (default 2)
	Batch           int     `yaml:"batch"`            // events per write (default 500)
	Buffer          int     `yaml:"buffer"`           // events held in memory (default 10000)
	MongoDatabase   string  `yaml:"mongo_database"`   // used when AISS_MONGO_URI is set
	MongoCollection string  `yaml:"mongo_collection"` // default dlp_events
	RetentionDays   int     `yaml:"retention_days"`   // default 365
}

// StdoutOn reports whether events go to the standard output.
func (j Journal) StdoutOn() bool { return j.Stdout == nil || *j.Stdout }

// Console is the administration console. It starts only when the
// environment variable AISS_ADMIN_KEY holds its key.
type Console struct {
	Listen string `yaml:"listen"` // default :4101
}

// Config is the whole policy file.
type Config struct {
	Mode            string               `yaml:"mode"` // audit (default) or enforce
	Console         Console              `yaml:"console"`
	Journal         Journal              `yaml:"journal"`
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

// Load reads the file at path, applies the environment (AISS_MODE,
// AISS_LISTEN, AISS_UPSTREAM) and validates the result.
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
	if v := os.Getenv("AISS_CONSOLE_LISTEN"); v != "" {
		c.Console.Listen = v
	}
	if c.Console.Listen == "" {
		c.Console.Listen = ":4101"
	}
	if v := os.Getenv("AISS_MODE"); v != "" {
		c.Mode = v
	}
	if c.Mode == "" {
		c.Mode = Audit
	}
	if c.Mode != Audit && c.Mode != Enforce {
		return nil, fmt.Errorf("mode : « %s » inconnu (audit ou enforce)", c.Mode)
	}
	if c.Journal.MongoDatabase == "" {
		c.Journal.MongoDatabase = "aismartshield"
	}
	if c.Journal.MongoCollection == "" {
		c.Journal.MongoCollection = "dlp_events"
	}
	if c.Journal.RetentionDays == 0 {
		c.Journal.RetentionDays = 365
	}
	if c.Journal.RetentionDays < 0 || c.Journal.FlushSeconds < 0 || c.Journal.Batch < 0 || c.Journal.Buffer < 0 {
		return nil, fmt.Errorf("journal : les valeurs doivent être positives")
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
	if c.MinScore < 0 || c.MinScore > 1 {
		return nil, fmt.Errorf("min_score : %v hors de l'intervalle ]0, 1]", c.MinScore)
	}
	if c.MaxBodyMB < 0 {
		return nil, fmt.Errorf("max_body_mb : %d doit être positif", c.MaxBodyMB)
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
	for name, in := range c.Instances {
		if in == nil || in.KeyEnv == "" {
			continue
		}
		if in.key = os.Getenv(in.KeyEnv); in.key == "" {
			return nil, fmt.Errorf("instances.%s.key_env : la variable %s est vide", name, in.KeyEnv)
		}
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
	zones := map[string]bool{"default": true, c.DefaultZone: true}
	for i, z := range c.Zones {
		if z.Zone == "" {
			return fmt.Errorf("zones[%d] : nom de zone manquant", i)
		}
		zones[z.Zone] = true
		for _, pat := range z.Models {
			if strings.TrimSpace(pat) == "" || strings.ContainsAny(pat, "[]\\") {
				return fmt.Errorf("zones.%s : motif « %s » invalide (seuls * et ? sont permis)", z.Zone, pat)
			}
		}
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
				if !zones[zone] {
					return fmt.Errorf("policies.%s.%s : zone « %s » inconnue (déclarez-la dans zones ou utilisez default)", name, cat, zone)
				}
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
			if glob(pat, model) {
				return z.Zone
			}
		}
	}
	return c.DefaultZone
}

// glob matches a model name against a pattern where * stands for any run of
// characters, including "/" (infomaniak/* covers infomaniak/org/model), and
// ? for one character. The comparison ignores ASCII case.
func glob(pat, name string) bool {
	pat, name = strings.ToLower(pat), strings.ToLower(name)
	p, n, star, mark := 0, 0, -1, 0
	for n < len(name) {
		switch {
		case p < len(pat) && (pat[p] == '?' || pat[p] == name[n]):
			p++
			n++
		case p < len(pat) && pat[p] == '*':
			star, mark = p, n
			p++
		case star >= 0:
			p = star + 1
			mark++
			n = mark
		default:
			return false
		}
	}
	for p < len(pat) && pat[p] == '*' {
		p++
	}
	return p == len(pat)
}

// Hint reports whether the proxy tells the model to copy tokens unchanged.
func (c *Config) Hint() bool { return c.PseudonymHint == nil || *c.PseudonymHint }
