package util

import (
	"net"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"
)

var (
	usernameRegex *regexp.Regexp
	usernameOnce  sync.Once

	emailRegex *regexp.Regexp
	emailOnce  sync.Once

	appNameRegex *regexp.Regexp
	appNameOnce  sync.Once
)

func getUsernameRegex() *regexp.Regexp {
	usernameOnce.Do(func() {
		usernameRegex = regexp.MustCompile(`^[a-zA-Z0-9_]{1,32}$`)
	})
	return usernameRegex
}

func getEmailRegex() *regexp.Regexp {
	emailOnce.Do(func() {
		emailRegex = regexp.MustCompile(`^[a-zA-Z0-9_%+-]+(?:\.[a-zA-Z0-9_%+-]+)*@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)
	})
	return emailRegex
}

func getAppNameRegex() *regexp.Regexp {
	appNameOnce.Do(func() {
		appNameRegex = regexp.MustCompile(`^[\w\p{Han}]{1,64}$`)
	})
	return appNameRegex
}

func IsValidUsername(username string) bool {
	return getUsernameRegex().MatchString(username)
}

func IsValidEmail(email string) bool {
	if len(email) < 6 || len(email) > 128 {
		return false
	}
	return getEmailRegex().MatchString(email)
}

func IsValidPassword(password string) bool {
	charCount := utf8.RuneCountInString(password)
	if charCount < 6 || charCount > 18 {
		return false
	}
	for _, r := range password {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\v' || r == '\f' || r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func IsValidAppName(name string) bool {
	return getAppNameRegex().MatchString(name)
}

func IsValidIPOrURLList(list []string) bool {
	if len(list) == 0 {
		return false
	}

	for _, s := range list {
		if net.ParseIP(s) != nil {
			continue
		}

		u, err := url.ParseRequestURI(s)
		scheme := strings.ToLower(u.Scheme)
		isHTTPURL := err == nil && (scheme == "http" || scheme == "https") && u.Hostname() != ""
		if !isHTTPURL {
			return false
		}
	}

	return true
}
