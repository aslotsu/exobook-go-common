// Package notifications defines the canonical, cross-service notification event contract.
//
// It is the single source of truth for the event shape that domain backends (exo-be and
// peers) publish to NATS and that notification-worker consumes. Per the authoritative
// architecture, identity, navigation, and dedupe are separate concerns:
//
//   - EventID     transport identity, for replay / idempotent consumption safety
//   - DedupeKey   business collapse identity (action-aware; see helpers below)
//   - TargetID    the navigation target the client opens (e.g. the post)
//   - EntityID    the created business entity for distinct actions (e.g. a reply)
package notifications

import "fmt"

// SchemaVersion is the current canonical event schema version. Consumers use its presence
// (and value) to distinguish canonical events from legacy ones during migration.
const SchemaVersion = 1

// NATS subjects, stable under notifications.>.
const (
	SubjectPostLike     = "notifications.post.like"
	SubjectCommentLike  = "notifications.comment.like"
	SubjectReplyPost    = "notifications.reply.post"
	SubjectReplyComment = "notifications.reply.comment"
)

// Target/entity kind values.
const (
	KindPost    = "post"
	KindComment = "comment"
	KindLike    = "like"
	KindReply   = "reply"
)

// Payload carries the human-facing fields a client needs to render the notification,
// denormalized at publish time so the worker/read path need not look them up.
type Payload struct {
	ActorName    string `json:"actor_name"`
	ActorPicture string `json:"actor_picture"`
	ActorBio     string `json:"actor_bio"`
	Excerpt      string `json:"excerpt"`
}

// Event is the canonical notification event published by domain backends.
type Event struct {
	EventID       string  `json:"event_id"`
	SchemaVersion int     `json:"schema_version"`
	Type          string  `json:"type"` // one of the Subject* values
	OwnerID       string  `json:"owner_id"`
	ActorID       string  `json:"actor_id"`
	TargetKind    string  `json:"target_kind"`
	TargetID      string  `json:"target_id"`
	EntityKind    string  `json:"entity_kind"`
	EntityID      string  `json:"entity_id"`
	DedupeKey     string  `json:"dedupe_key"`
	OccurredAt    string  `json:"occurred_at"` // RFC3339
	Payload       Payload `json:"payload"`
}

// IsCanonical reports whether a decoded event is in the canonical schema (vs a legacy
// shape). A non-zero SchemaVersion is the discriminator.
func (e Event) IsCanonical() bool {
	return e.SchemaVersion > 0
}

// Dedupe-key helpers. Likes collapse on actor+target; replies/comments stay distinct per
// created entity. target_id is NEVER used as the dedupe key (that conflates navigation with
// collapse semantics, the exact trap that causes duplicate likes or collapsed replies).

// LikePostKey collapses repeat likes of a post by the same actor.
func LikePostKey(actorID, postID string) string {
	return fmt.Sprintf("like:%s:post:%s", actorID, postID)
}

// LikeCommentKey collapses repeat likes of a comment by the same actor.
func LikeCommentKey(actorID, commentID string) string {
	return fmt.Sprintf("like:%s:comment:%s", actorID, commentID)
}

// ReplyToPostKey keys on the reply itself so each reply remains a distinct notification.
func ReplyToPostKey(replyID string) string {
	return fmt.Sprintf("reply:post:%s", replyID)
}

// ReplyToCommentKey keys on the reply itself so each reply remains a distinct notification.
func ReplyToCommentKey(replyID string) string {
	return fmt.Sprintf("reply:comment:%s", replyID)
}
