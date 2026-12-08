FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /aismartshield ./cmd/aismartshield

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /aismartshield /aismartshield
COPY policy.example.yaml /etc/aismartshield/policy.yaml
ENV AISS_CONFIG=/etc/aismartshield/policy.yaml
EXPOSE 4100
USER nonroot
ENTRYPOINT ["/aismartshield"]
