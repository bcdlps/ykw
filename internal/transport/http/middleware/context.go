package middleware

import (
	"context"

	"github.com/google/uuid"
)

type appIDKey struct{}
type userIDKey struct{}
type sessionIdentityKey struct{}

func WithAppID(ctx context.Context, appID int64) context.Context {
	return context.WithValue(ctx, appIDKey{}, appID)
}

func AppIDFromContext(ctx context.Context) (int64, bool) {
	appID, ok := ctx.Value(appIDKey{}).(int64)
	return appID, ok
}

func WithUserUUID(ctx context.Context, userID uuid.UUID) context.Context {
	return context.WithValue(ctx, userIDKey{}, userID)
}

func UserUUIDFromContext(ctx context.Context) (uuid.UUID, bool) {
	userUUID, ok := ctx.Value(userIDKey{}).(uuid.UUID)
	return userUUID, ok
}

func WithSessionIdentity(ctx context.Context, sessionIdentity uuid.UUID) context.Context {
	return context.WithValue(ctx, sessionIdentityKey{}, sessionIdentity)
}

func SessionIdentityFromContext(ctx context.Context) (uuid.UUID, bool) {
	sid, ok := ctx.Value(sessionIdentityKey{}).(uuid.UUID)
	return sid, ok
}
