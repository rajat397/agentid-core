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
RUN /out/agentid mint-dev --out /demo-generated/agentid-dev --minutes 1440

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/agentid /agentid
COPY --from=builder /out/mock-mcp /mock-mcp
COPY --from=builder --chown=65532:65532 /demo-generated/agentid-dev /demo
COPY examples/glama/mcp.json /demo/mcp.json
ENV TRYIT_DOWNSTREAM_TOKEN=glama-demo
WORKDIR /demo
USER 65532:65532
ENTRYPOINT ["/agentid"]
CMD ["wrap", "--config", "/demo/mcp.json", "--", "/mock-mcp"]
