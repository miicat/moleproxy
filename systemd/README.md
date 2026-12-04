# Running moleproxy with systemd

The sample [moleproxy.service](moleproxy.service) runs `/opt/moleproxy/moleproxy` and loads its configuration from `/etc/moleproxy/moleproxy.conf`. Edit `LoadCredential=`, `ExecStartPre=`, and `ExecStart=` in the unit if you use different paths.

From a source checkout after building moleproxy, install the executable, configuration, and unit. Replace `/path/to/moleproxy.conf` with the path to your configuration.

```bash
sudo install -D -m 755 moleproxy /opt/moleproxy/moleproxy
sudo install -D -m 600 /path/to/moleproxy.conf /etc/moleproxy/moleproxy.conf
sudo install -m 644 systemd/moleproxy.service /etc/systemd/system/moleproxy.service
sudo systemctl daemon-reload
sudo systemctl enable --now moleproxy.service
systemctl status moleproxy.service
```

To load the WireGuard settings as part of the credential, put `[Interface]` and `[Peer]` in the main configuration. If you use `WGConfig`, specify an absolute path that the service user can read.

Use `sudo journalctl -u moleproxy.service` to view logs. To enable silent mode, add `-s` to `ExecStart=`.
