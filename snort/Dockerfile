# Sử dụng Ubuntu 22.04 để có môi trường biên dịch tốt nhất
FROM ubuntu:22.04 AS builder

ENV DEBIAN_FRONTEND=noninteractive

# Cài đặt dependencies
# ĐÃ THÊM: libflatbuffers-dev (quan trọng cho Snort 3 hiện đại)
RUN apt-get update && apt-get install -y \
    build-essential \
    libpcap-dev \
    libpcre3-dev \
    libnet1-dev \
    zlib1g-dev \
    luajit \
    hwloc \
    libdnet-dev \
    libdumbnet-dev \
    bison \
    flex \
    liblzma-dev \
    openssl \
    libssl-dev \
    pkg-config \
    libhwloc-dev \
    cmake \
    cpputest \
    libsqlite3-dev \
    uuid-dev \
    libcmocka-dev \
    libnetfilter-queue-dev \
    libmnl-dev \
    autotools-dev \
    libluajit-5.1-dev \
    libunwind-dev \
    libtirpc-dev \
    libflatbuffers-dev \
    git \
    wget \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt

# --- Cài đặt LibDAQ (Phiên bản ổn định v3.0.13) ---
# Thay vì git clone master, ta dùng -b v3.0.13
RUN git clone -b v3.0.13 https://github.com/snort3/libdaq.git && \
    cd libdaq && \
    ./bootstrap && \
    ./configure --prefix=/usr/local && \
    make -j$(nproc) && \
    make install && \
    ldconfig

# --- Cài đặt Snort 3 (Phiên bản ổn định 3.1.76.0) ---
WORKDIR /opt
ENV PKG_CONFIG_PATH=/usr/local/lib/pkgconfig:$PKG_CONFIG_PATH

# Thay vì git clone master, ta dùng -b 3.1.76.0
RUN git clone -b 3.1.76.0 https://github.com/snort3/snort3.git && \
    cd snort3 && \
    ./configure_cmake.sh --prefix=/usr/local --disable-static-daq && \
    cd build && \
    make -j$(nproc) && \
    make install

# --- Giai đoạn 2: Runner ---
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# Cài đặt runtime dependencies
RUN apt-get update && apt-get install -y \
    libpcap0.8 \
    libpcre3 \
    libnet1 \
    zlib1g \
    libnuma1 \
    libluajit-5.1-2 \
    libhwloc15 \
    libdnet \
    libdumbnet1 \
    tcpdump \
    liblzma5 \
    openssl \
    libssl3 \
    libsqlite3-0 \
    libuuid1 \
    libnetfilter-queue1 \
    libmnl0 \
    libunwind8 \
    libtirpc3 \
    libflatbuffers1 \
    ethtool \
    iproute2 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /usr/local /usr/local
RUN ldconfig

# Tạo cấu trúc thư mục
RUN mkdir -p /var/log/snort && \
    mkdir -p /usr/local/etc/snort/rules && \
    mkdir -p /usr/local/lib/snort_dynamicrules && \
    touch /usr/local/etc/snort/rules/local.rules

# Thiết lập biến môi trường
ENV LUA_PATH=/usr/local/include/snort/lua/\?.lua\;\;
ENV SNORT_LUA_PATH=/usr/local/etc/snort

# Kiểm tra version khi chạy container để đảm bảo cài thành công
CMD ["snort", "-V"]
