# The E2E function image (ADR-061 Stage 1). It echoes "ok:" and the hex input.
# Pinned by digest (public.ecr.aws/docker/library/busybox:1.36, index digest).
FROM public.ecr.aws/docker/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662
ENTRYPOINT ["/bin/sh","-c","printf ok:%s \"$OI_INVOKE_BODY\""]
