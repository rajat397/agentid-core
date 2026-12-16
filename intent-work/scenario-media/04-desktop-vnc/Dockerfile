# Self-contained recordable desktop: X server, window manager, terminals, file
# manager, browser, VNC server and ffmpeg all inside the container. Docker here
# is a snap, so host X sockets cannot be shared; everything runs in one namespace
# and the MP4 is written to a mounted home-directory path.
FROM debian:12-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      xvfb openbox xterm git tmux x11vnc pcmanfm chromium ffmpeg curl procps \
      xfonts-base fonts-dejavu-core dbus-x11 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]
