# Running moleproxy with FreeBSD rc.d

The sample [rc.d script](moleproxy) runs `/usr/local/bin/moleproxy` with `/usr/local/etc/moleproxy.conf`. Edit `procname`, `moleproxy_bin`, and `moleproxy_conf` in the script if you use different paths.

From a source checkout, build and install moleproxy. Replace `/path/to/moleproxy.conf` with the path to your configuration.

```bash
CGO_ENABLED=0 go build -o moleproxy ./cmd/moleproxy
sudo install -m 755 moleproxy /usr/local/bin/moleproxy
sudo install -m 600 /path/to/moleproxy.conf /usr/local/etc/moleproxy.conf
sudo install -m 755 rc.d/moleproxy /usr/local/etc/rc.d/moleproxy
sudo sysrc moleproxy_enable=YES
sudo service moleproxy start
sudo service moleproxy status
```
