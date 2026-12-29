FROM python:3.12-slim-trixie
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* && mkdir -p /run/sshd && useradd -m -s /bin/sh deploy && passwd -d deploy
RUN pip install --no-cache-dir "pyjwt[crypto]>=2.10,<3"
COPY service.py /service.py
