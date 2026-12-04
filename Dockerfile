# Start by building the application.
FROM docker.io/golang:1.26 as build

WORKDIR /usr/src/moleproxy
COPY . .

RUN make

# Now copy it into our base image.
FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /usr/src/moleproxy/moleproxy /usr/bin/moleproxy
COPY LICENSE NOTICE.txt /usr/share/doc/moleproxy/

VOLUME [ "/etc/moleproxy" ]
ENTRYPOINT [ "/usr/bin/moleproxy" ]
CMD [ "--config", "/etc/moleproxy/moleproxy.conf" ]

LABEL org.opencontainers.image.title="moleproxy"
LABEL org.opencontainers.image.description="Userspace WireGuard proxy with Mullvad post-quantum tunnel support"
LABEL org.opencontainers.image.licenses="ISC"
