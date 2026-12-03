# Used by goreleaser, which supplies the prebuilt binary.
FROM gcr.io/distroless/static-debian12:nonroot
COPY pqcaudit /usr/local/bin/pqcaudit
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/pqcaudit"]
