package shield

import (
	"context"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// mongoSink stores events in a MongoDB collection. Old events expire through
// a TTL index on their date.
type mongoSink struct {
	client *mongo.Client
	coll   *mongo.Collection
}

// NewMongoSink connects to MongoDB and prepares the collection. The server
// does not have to be reachable yet: events wait in memory until it is.
func NewMongoSink(uri, database, collection string, retentionDays int) (Sink, error) {
	client, err := mongo.Connect(options.Client().ApplyURI(uri).SetServerSelectionTimeout(5 * time.Second))
	if err != nil {
		return nil, err
	}
	s := &mongoSink{client: client, coll: client.Database(database).Collection(collection)}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Best effort: a failure here is retried by nobody, but writes still work.
	_, _ = s.coll.Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "ts", Value: 1}}, Options: options.Index().SetExpireAfterSeconds(int32(retentionDays * 86400))},
		{Keys: bson.D{{Key: "event", Value: 1}, {Key: "ts", Value: -1}}},
		{Keys: bson.D{{Key: "req", Value: 1}}},
	})
	return s, nil
}

// Write inserts a batch. Events carry their own identifier, so a batch sent
// again after a partial failure does not create duplicates.
func (s *mongoSink) Write(batch []Event) error {
	docs := make([]any, len(batch))
	for i := range batch {
		docs[i] = &batch[i]
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := s.coll.InsertMany(ctx, docs, options.InsertMany().SetOrdered(false))
	if err != nil && mongo.IsDuplicateKeyError(err) {
		return nil
	}
	return err
}

func (s *mongoSink) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.client.Disconnect(ctx)
}
