BINARY := daemondeckd
DIST_DIR := ../dist

.PHONY: build freebsd-amd64 freebsd-arm64 test run clean

build:
	go build -trimpath -ldflags="-s -w" -o $(BINARY) .

freebsd-amd64:
	CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(BINARY)-freebsd-amd64 .

freebsd-arm64:
	CGO_ENABLED=0 GOOS=freebsd GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(BINARY)-freebsd-arm64 .

test:
	go test -v ./...

run:
	DIST_DIR=$(DIST_DIR) PORT=3000 go run .

clean:
	rm -f $(BINARY) $(BINARY)-freebsd-amd64 $(BINARY)-freebsd-arm64
