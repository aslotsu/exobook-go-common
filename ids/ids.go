// Package ids generates compact, prefixed IDs for Exobook services.
package ids

import (
	"crypto/rand"
	"fmt"
	"io"
	"strings"
)

const (
	// BodyLength is the number of random base62 characters after the prefix.
	BodyLength = 16

	PrefixChat              = "chat"
	PrefixCourse            = "course"
	PrefixGroup             = "group"
	PrefixMarketplaceItem   = "item"
	PrefixMediaObject       = "media"
	PrefixMeeting           = "meeting"
	PrefixModerationCase    = "modcase"
	PrefixNotificationEvent = "event"
	PrefixPost              = "post"
	PrefixProject           = "project"
	PrefixReply             = "reply"
	PrefixReport            = "report"
	PrefixShoppingRow       = "shoprow"
)

const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

const maxRandomByte = byte(248) // highest multiple of len(alphabet) below 256

// New returns a prefixed ID in the form "<prefix>_<16 base62 chars>".
func New(prefix string) (string, error) {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		return "", fmt.Errorf("ids: prefix is required")
	}
	if strings.Contains(prefix, "_") {
		return "", fmt.Errorf("ids: prefix must not contain underscore")
	}

	body, err := randomBase62(BodyLength)
	if err != nil {
		return "", err
	}
	return prefix + "_" + body, nil
}

// MustNew returns a new prefixed ID or panics if the system CSPRNG fails.
func MustNew(prefix string) string {
	id, err := New(prefix)
	if err != nil {
		panic(err)
	}
	return id
}

func NewChatID() string              { return MustNew(PrefixChat) }
func NewCourseID() string            { return MustNew(PrefixCourse) }
func NewGroupID() string             { return MustNew(PrefixGroup) }
func NewMarketplaceItemID() string   { return MustNew(PrefixMarketplaceItem) }
func NewMediaObjectID() string       { return MustNew(PrefixMediaObject) }
func NewMeetingID() string           { return MustNew(PrefixMeeting) }
func NewModerationCaseID() string    { return MustNew(PrefixModerationCase) }
func NewNotificationEventID() string { return MustNew(PrefixNotificationEvent) }
func NewPostID() string              { return MustNew(PrefixPost) }
func NewProjectID() string           { return MustNew(PrefixProject) }
func NewReplyID() string             { return MustNew(PrefixReply) }
func NewReportID() string            { return MustNew(PrefixReport) }
func NewShoppingRowID() string       { return MustNew(PrefixShoppingRow) }

func randomBase62(length int) (string, error) {
	if length <= 0 {
		return "", fmt.Errorf("ids: length must be positive")
	}

	out := make([]byte, 0, length)
	buf := make([]byte, length*2)
	for len(out) < length {
		if _, err := io.ReadFull(rand.Reader, buf); err != nil {
			return "", fmt.Errorf("ids: read random bytes: %w", err)
		}
		for _, b := range buf {
			if b >= maxRandomByte {
				continue
			}
			out = append(out, alphabet[int(b)%len(alphabet)])
			if len(out) == length {
				break
			}
		}
	}
	return string(out), nil
}
