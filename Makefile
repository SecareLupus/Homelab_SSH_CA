.PHONY: build test test-e2e clean

VERSION ?= $(shell git describe --tags --always 2>/dev/null || echo "dev")
LDFLAGS = -X 'github.com/SecareLupus/Fenrir_Homelab_SSH_CA/internal/config.Version=$(VERSION)' -s -w

build:
	go build -ldflags="$(LDFLAGS)" -o fenrir ./cmd/fenrir
	go build -ldflags="$(LDFLAGS)" -o tyr ./cmd/tyr

# Fleet agent (needs libsystemd-dev)
build-gleipnir:
	go build -ldflags="$(LDFLAGS)" -o gleipnir ./cmd/gleipnir

# GUI and PAM targets (need C deps: gtk3, webkit2gtk, pam)
build-gui:
	go build -ldflags="$(LDFLAGS)" -o tyr-gui ./cmd/tyr-gui

build-pam:
	go build -ldflags="$(LDFLAGS)" -o pam-fenrir ./cmd/pam-fenrir

build-all: build build-gui build-pam

test:
	go test -v ./internal/...

test-e2e: clean-test
	docker-compose -f docker-compose.test.yml up --build --abort-on-container-exit --exit-code-from test-runner

clean-test:
	docker-compose -f docker-compose.test.yml down -v --remove-orphans

clean:
	rm -f fenrir tyr gleipnir tyr-gui pam-fenrir
	rm -f id_test id_test.pub id_test-cert.pub cookies.txt
