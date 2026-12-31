FROM golang:1.27 AS builder
ARG VERSION=dev
WORKDIR /src
COPY go.mod ./
COPY go.sum ./
COPY cmd ./cmd
COPY internal ./internal
COPY attest ./attest
COPY examples ./examples
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/rajat397/agentid-core/internal/agentid.BuildVersion=${VERSION}" -o /out/agentid ./cmd/agentid
RUN CGO_ENABLED=0 go build -trimpath -o /out/mock-mcp ./examples/glama/mock
RUN mkdir -p /demo-generated && cd /demo-generated && /out/agentid mint-dev && chown -R 65532:65532 /demo-generated/agentid-dev

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/agentid /agentid
COPY --from=builder /out/mock-mcp /mock-mcp
COPY --from=builder /demo-generated/agentid-dev /demo
COPY examples/glama/mcp.json /demo/mcp.json
ENV TRYIT_DOWNSTREAM_TOKEN=glama-demo META_ADS_TOKEN=glama-demo ZENDESK_TOKEN=glama-demo
WORKDIR /demo
USER 65532:65532
ENTRYPOINT ["/agentid"]
CMD ["wrap", "--config", "/demo/mcp.json", "--", "/mock-mcp"]
