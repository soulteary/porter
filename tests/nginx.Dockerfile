FROM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY internal ./internal
RUN CGO_ENABLED=0 go test -c -o /gateway.test ./internal/gateway

FROM nginx:stable-alpine@sha256:583b7f2fce1cdb8da5ad5c39ebd3c33b98b87d493190e548bdee1fa8c619c311
COPY --from=build /gateway.test /checks/gateway.test
COPY examples/nginx.conf /checks/nginx.conf
ENV PORTER_NGINX=/usr/sbin/nginx
ENV PORTER_NGINX_CONFIG=/checks/nginx.conf
ENTRYPOINT ["/checks/gateway.test", "-test.run=TestNginxTrustBoundary", "-test.v"]
