FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /xenon ./cmd/xenon

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /xenon /xenon
EXPOSE 5000 5443
ENTRYPOINT ["/xenon", "-addr", ":5000", "-tls-addr", ":5443"]
