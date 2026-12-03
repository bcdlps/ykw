package redis

import (
	"bcdlps/ykw/internal/conf"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

type testItem struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

func newTestConfig(addr, prefix string) conf.Redis {
	return conf.Redis{
		Addr:            addr,
		Password:        "",
		DB:              0,
		Prefix:          prefix,
		PoolSize:        16,
		MinIdleConns:    4,
		MaxIdleConns:    8,
		MaxRetries:      1,
		DialTimeout:     2 * time.Second,
		ReadTimeout:     2 * time.Second,
		WriteTimeout:    2 * time.Second,
		PoolTimeout:     2 * time.Second,
		ConnMaxIdleTime: time.Minute,
		ConnMaxLifetime: 5 * time.Minute,
	}
}

func startMiniWithRedis(t *testing.T, prefix string) (*miniredis.Miniredis, *Redis) {
	t.Helper()

	s := miniredis.RunT(t)
	if err := Init(newTestConfig(s.Addr(), prefix)); err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	t.Cleanup(func() {
		_ = Close()
	})

	return s, DB()
}

func TestLifecycle_InitDBAndClose(t *testing.T) {
	s := miniredis.RunT(t)
	addr := s.Addr()

	if err := Init(newTestConfig(addr, "p1")); err != nil {
		t.Fatalf("first Init failed: %v", err)
	}
	r1 := DB()
	if r1.Client() == nil {
		t.Fatal("expected non-nil underlying client")
	}

	if err := Init(newTestConfig(addr, "p2")); err != nil {
		t.Fatalf("second Init failed: %v", err)
	}
	r2 := DB()
	if got := r2.Key("k"); got != "p2:k" {
		t.Fatalf("unexpected key after re-init: %s", got)
	}

	if err := Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if err := Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}

	s.Close()
	if err := Init(newTestConfig(addr, "p3")); err == nil {
		t.Fatal("expected Init to fail when redis is down")
	}
}

func TestStringAndKeyOps(t *testing.T) {
	s, r := startMiniWithRedis(t, "app")
	ctx := context.Background()

	if got := r.Key("user:1"); got != "app:user:1" {
		t.Fatalf("got %q, want %q", got, "app:user:1")
	}
	noPrefix := &Redis{client: r.Client(), prefix: ""}
	if got := noPrefix.Key("user:1"); got != "user:1" {
		t.Fatalf("got %q, want %q", got, "user:1")
	}

	if _, err := r.Get(ctx, "none"); !errors.Is(err, ErrNil) {
		t.Fatalf("Get missing: got %v, want ErrNil", err)
	}
	if _, err := r.GetDel(ctx, "none"); !errors.Is(err, ErrNil) {
		t.Fatalf("GetDel missing: got %v, want ErrNil", err)
	}

	if err := r.Set(ctx, "k1", "v1", 20*time.Second); err != nil {
		t.Fatalf("Set failed: %v", err)
	}
	got, err := r.Get(ctx, "k1")
	if err != nil || got != "v1" {
		t.Fatalf("Get k1: got %q, %v", got, err)
	}

	ttl, err := r.TTL(ctx, "k1")
	if err != nil || ttl <= 0 {
		t.Fatalf("expected positive TTL, got %v, err=%v", ttl, err)
	}

	if err := r.Expire(ctx, "k1", 30*time.Second); err != nil {
		t.Fatalf("Expire failed: %v", err)
	}
	s.FastForward(25 * time.Second)
	if got, err := r.Get(ctx, "k1"); err != nil || got != "v1" {
		t.Fatalf("expected k1 alive after Expire, got %q, %v", got, err)
	}

	if err := r.SetForever(ctx, "forever", "perm"); err != nil {
		t.Fatalf("SetForever failed: %v", err)
	}
	s.FastForward(24 * time.Hour)
	if got, err := r.Get(ctx, "forever"); err != nil || got != "perm" {
		t.Fatalf("Get forever: got %q, %v", got, err)
	}

	ok, err := r.SetNX(ctx, "nx", "1", 10*time.Second)
	if err != nil || !ok {
		t.Fatalf("first SetNX: ok=%v, err=%v", ok, err)
	}
	ok, err = r.SetNX(ctx, "nx", "2", 10*time.Second)
	if err != nil || ok {
		t.Fatalf("duplicate SetNX: ok=%v, err=%v", ok, err)
	}

	if err := r.Del(ctx); err != nil {
		t.Fatalf("empty Del failed: %v", err)
	}
	ok, err = r.Exists(ctx, "nx")
	if err != nil || !ok {
		t.Fatalf("Exists nx: ok=%v, err=%v", ok, err)
	}
	if err := r.Del(ctx, "nx", "forever"); err != nil {
		t.Fatalf("Del failed: %v", err)
	}
	ok, err = r.Exists(ctx, "nx")
	if err != nil || ok {
		t.Fatalf("expected nx deleted: ok=%v, err=%v", ok, err)
	}

	if err := r.Set(ctx, "once", "secret", 0); err != nil {
		t.Fatalf("Set once failed: %v", err)
	}
	delVal, err := r.GetDel(ctx, "once")
	if err != nil || delVal != "secret" {
		t.Fatalf("GetDel once: got %q, %v", delVal, err)
	}
	if _, err := r.Get(ctx, "once"); !errors.Is(err, ErrNil) {
		t.Fatalf("expected once deleted after GetDel, got %v", err)
	}
}

func TestJSONOps(t *testing.T) {
	_, r := startMiniWithRedis(t, "json")
	ctx := context.Background()

	src := testItem{ID: 42, Name: "widget"}
	if err := r.SetJSON(ctx, "item:42", src, time.Minute); err != nil {
		t.Fatalf("SetJSON failed: %v", err)
	}

	var dst testItem
	if err := r.GetJSON(ctx, "item:42", &dst); err != nil {
		t.Fatalf("GetJSON failed: %v", err)
	}
	if dst != src {
		t.Fatalf("got %+v, want %+v", dst, src)
	}

	var deleted testItem
	if err := r.GetDelJSON(ctx, "item:42", &deleted); err != nil {
		t.Fatalf("GetDelJSON failed: %v", err)
	}
	if deleted != src {
		t.Fatalf("got %+v, want %+v", deleted, src)
	}

	if err := r.GetJSON(ctx, "item:42", &dst); !errors.Is(err, ErrNil) {
		t.Fatalf("expected ErrNil, got %v", err)
	}
	if err := r.GetDelJSON(ctx, "item:42", &dst); !errors.Is(err, ErrNil) {
		t.Fatalf("expected ErrNil, got %v", err)
	}

	if err := r.Set(ctx, "bad:json", "{not-json", time.Minute); err != nil {
		t.Fatalf("Set bad:json failed: %v", err)
	}
	if err := r.GetJSON(ctx, "bad:json", &dst); err == nil || errors.Is(err, ErrNil) {
		t.Fatalf("expected unmarshal error, got %v", err)
	}

	if err := r.SetJSON(ctx, "bad:type", make(chan int), time.Minute); err == nil {
		t.Fatal("expected marshal error for channel")
	}
}

func TestSetAndCounterOps(t *testing.T) {
	_, r := startMiniWithRedis(t, "ops")
	ctx := context.Background()

	if err := r.SAdd(ctx, "tags", "go", "redis", "auth"); err != nil {
		t.Fatalf("SAdd failed: %v", err)
	}
	members, err := r.SMembers(ctx, "tags")
	if err != nil {
		t.Fatalf("SMembers failed: %v", err)
	}
	slices.Sort(members)
	if !slices.Equal(members, []string{"auth", "go", "redis"}) {
		t.Fatalf("unexpected members: %v", members)
	}

	if err := r.SRem(ctx, "tags", "go"); err != nil {
		t.Fatalf("SRem failed: %v", err)
	}
	members, err = r.SMembers(ctx, "tags")
	if err != nil {
		t.Fatalf("SMembers after SRem failed: %v", err)
	}
	slices.Sort(members)
	if !slices.Equal(members, []string{"auth", "redis"}) {
		t.Fatalf("unexpected members after SRem: %v", members)
	}

	v, err := r.Incr(ctx, "hits")
	if err != nil || v != 1 {
		t.Fatalf("Incr: got %d, %v", v, err)
	}
	v, err = r.IncrBy(ctx, "hits", 9)
	if err != nil || v != 10 {
		t.Fatalf("IncrBy: got %d, %v", v, err)
	}
}

func TestEvalAndRateLimit(t *testing.T) {
	s, r := startMiniWithRedis(t, "rl")
	ctx := context.Background()

	res, err := r.Eval(ctx, "redis.call('SET', KEYS[1], ARGV[1]); return redis.call('GET', KEYS[1])", []string{"custom"}, "ok")
	if err != nil || res != "ok" {
		t.Fatalf("Eval failed: res=%v, err=%v", res, err)
	}

	for i := 1; i <= 4; i++ {
		allowed, err := r.RateLimitByLua(ctx, "api:login", 10*time.Second, 3)
		if err != nil {
			t.Fatalf("attempt %d err: %v", i, err)
		}
		want := i <= 3
		if allowed != want {
			t.Fatalf("attempt %d: got %v, want %v", i, allowed, want)
		}
	}

	s.FastForward(11 * time.Second)
	allowed, err := r.RateLimitByLua(ctx, "api:login", 10*time.Second, 3)
	if err != nil || !allowed {
		t.Fatalf("expected allowed after window reset, allowed=%v, err=%v", allowed, err)
	}
}

func TestBloomWithoutModule(t *testing.T) {
	_, r := startMiniWithRedis(t, "bf")
	ctx := context.Background()

	if err := r.BloomAdd(ctx, "seen:email", "a@example.com"); err == nil {
		t.Fatal("expected error when RedisBloom module is not loaded in miniredis")
	}
	if _, err := r.BloomExists(ctx, "seen:email", "a@example.com"); err == nil {
		t.Fatal("expected error when RedisBloom module is not loaded in miniredis")
	}
}
