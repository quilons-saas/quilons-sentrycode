FROM scratch
ADD rootfs.tar /
USER 65532:65532
ENV LANG=C.UTF-8 HOME=/tmp TMPDIR=/tmp
WORKDIR /tmp
ENTRYPOINT ["/usr/local/bin/python3.13","-I","-B","/quilons-bandit.py"]
