FROM ubuntu:24.04 AS build

# Install our build dependencies
RUN apt-get update \
  && apt-get install -y \
    build-essential \
    libboost-all-dev \
    libssl-dev \
  && rm -rf /var/lib/apt/lists/*

COPY . /usr/local/src

WORKDIR /usr/local/src
  
RUN make

FROM ubuntu:24.04

# Install our run dependencies
RUN apt-get update \
  && apt-get install -y \
    build-essential \
    libboost-all-dev \
    libssl-dev \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /usr/local/bin

COPY --from=build /usr/local/src/litecoinz-seeder .

EXPOSE 53
EXPOSE 53/udp

ENTRYPOINT ["./litecoinz-seeder"]

CMD ["-h", "dnsseed.litecoinz.org", \
     "-n", "ns-seeder1.litecoinz.org,ns-seeder2.litecoinz.org", \
     "-m", "hostmaster.litecoinz.org", \
     "-p", "53"]
