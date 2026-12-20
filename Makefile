.PHONY: build test e2e keychain-test vet

build:
	CGO_ENABLED=1 go build -trimpath -o bin/sandbox-gh-token ./cmd/sandbox-gh-token

test:
	go test -race ./...
	go test -race -tags testhooks ./internal/hooks ./internal/fsx ./internal/lock ./internal/keychain ./internal/cli ./internal/tokenflow

# -count=1: the tests build the binary and the fakes themselves (go build in a
# subprocess), so Go's test cache key would miss production changes.
e2e:
	SGT_E2E_ROOT="$(SGT_E2E_ROOT)" go test -count=1 -race -tags testhooks ./test/e2e/...

# The race tests carry //go:build darwin && keychain && testhooks; fail if none are found.
keychain-test:
	go test -tags keychain ./internal/keychain
	go test -tags keychain,testhooks ./internal/keychain
	@go test -tags keychain,testhooks -list '.*' ./internal/keychain | grep -qx 'TestKeychainNoPromptOnLockRace' || { echo "TestKeychainNoPromptOnLockRace not found"; exit 1; }

vet:
	go vet ./...
	go vet -tags testhooks ./...
