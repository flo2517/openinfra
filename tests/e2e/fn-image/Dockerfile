# The E2E function image (ADR-061 Stage 1). It echoes "ok:" and the hex input.
# Pinned by tag; the CI run resolves and records the digest it pushed.
FROM busybox:1.36
ENTRYPOINT ["/bin/sh","-c","printf ok:%s \"$OI_INVOKE_BODY\""]
