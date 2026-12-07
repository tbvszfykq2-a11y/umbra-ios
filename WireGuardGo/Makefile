# Build the gomobile WireGuardGo XCFramework consumed by UmbraTunnel.
#
# iOS binds require macOS with Xcode. The Go package itself is portable and
# can be tested on Linux with `make -C WireGuardGo test`.
#
#   make -C WireGuardGo ios
#   make -C WireGuardGo test
#   make -C WireGuardGo clean

GO ?= go
GOBIN_DIR := $(shell $(GO) env GOPATH)/bin

# gomobile releases after 2026-05 require golang.org/x/mobile to be in the
# bound module's dependency graph, and current releases require Go 1.26.
# This pin predates both constraints and builds with the go 1.24 in go.mod.
GOMOBILE_VERSION ?= v0.0.0-20260120165949-40bd9ace6ce4

GOMOBILE ?= $(GOBIN_DIR)/gomobile
GOBIND ?= $(GOBIN_DIR)/gobind

FRAMEWORK := ../UmbraTunnel/Frameworks/WireGuardGo.xcframework
GO_SOURCES := $(shell find mobile -type f -name '*.go')

.PHONY: all ios xcframework tools test clean

all: ios

ios: $(FRAMEWORK)
xcframework: $(FRAMEWORK)

tools: $(GOMOBILE) $(GOBIND)

$(GOMOBILE):
	$(GO) install golang.org/x/mobile/cmd/gomobile@$(GOMOBILE_VERSION)

$(GOBIND):
	$(GO) install golang.org/x/mobile/cmd/gobind@$(GOMOBILE_VERSION)

$(FRAMEWORK): $(GOMOBILE) $(GOBIND) go.mod go.sum $(GO_SOURCES)
	@mkdir -p $(dir $(FRAMEWORK))
	PATH="$(GOBIN_DIR):$$PATH" $(GOMOBILE) bind -target=ios -prefix=WireGuardGo -o $(FRAMEWORK) ./mobile

test:
	$(GO) test ./...

clean:
	rm -rf $(FRAMEWORK)
