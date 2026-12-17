IMAGE ?= sregistry.mts.ru/k8s-nodescale/nodescale-crgen
TAG ?= 0.1.0
GO ?= go

.PHONY: all fmt vet test build docker-build image image-push image-save clean

all: fmt vet test build

fmt: ; $(GO) fmt ./...

vet: ; $(GO) vet ./...

test: ; $(GO) test ./...

build: ; mkdir -p bin && CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o bin/nodescale-crgen ./cmd/nodescale-crgen

docker-build: ; docker build -t $(IMAGE):$(TAG) -t $(IMAGE):latest .

image: docker-build

image-push: ; docker push $(IMAGE):$(TAG) && docker push $(IMAGE):latest

image-save: ; mkdir -p dist && docker save -o dist/nodescale-crgen-$(TAG).tar $(IMAGE):$(TAG)

clean: ; rm -rf bin dist
