FROM scratch
COPY --chmod=0555 trivy /trivy
COPY --chmod=0555 quilons-trivy /quilons-trivy
COPY notices/ /third-party/
USER 65532:65532
ENTRYPOINT ["/quilons-trivy"]
