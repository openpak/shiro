# syntax=docker/dockerfile:1
# Shiro Games' own online backend (Northgard on Switch first): lobby/ranked
# rendezvous plus the Nintendo token check. Plain HTTP inside the pod
# network — Traefik terminates the guest's TLS for the Shiro names, the same
# arrangement as platforms/switch/games/klei, servers/t17, platforms/switch/games/spelunky2 and the Among
# Us front.
FROM --platform=$BUILDPLATFORM golang:1.26-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/shirod ./cmd/shirod

FROM gcr.io/distroless/static@sha256:4c2cd1dee442c9a99924a378c7c126fac8fef14771579ef567c3f2bdd7a5122a
COPY --from=build /out/shirod /shirod
USER nonroot:nonroot
EXPOSE 22670 22671
ENTRYPOINT ["/shirod"]
