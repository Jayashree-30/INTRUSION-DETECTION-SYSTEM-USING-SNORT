FROM alpine:3.20
RUN apk add --no-cache bash nmap curl iputils
COPY simulate.sh /simulate.sh
RUN chmod +x /simulate.sh
CMD ["sleep", "infinity"]
