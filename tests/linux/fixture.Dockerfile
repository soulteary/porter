FROM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY internal ./internal
COPY tests/fixture ./cmd/acceptance-fixture
COPY tests/linux/peer ./cmd/linux-peer
RUN CGO_ENABLED=0 go build -trimpath -o /fixture ./cmd/acceptance-fixture
RUN CGO_ENABLED=0 go build -trimpath -o /peer ./cmd/linux-peer
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /fixture /fixture
COPY --from=build /peer /peer
ENTRYPOINT ["/fixture"]
