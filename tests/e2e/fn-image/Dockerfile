# The E2E function image (ADR-061 Stage 1). It echoes "ok:" and the hex input.
# Pinned by digest (public.ecr.aws/docker/library/busybox:1.36, index digest).
FROM public.ecr.aws/docker/library/busybox@sha256:850f8d5ddea5167d5818f023fbbf809d9dcffc9d3c844e597e26b27b401ab7d5
ENTRYPOINT ["/bin/sh","-c","printf ok:%s \"$OI_INVOKE_BODY\""]
