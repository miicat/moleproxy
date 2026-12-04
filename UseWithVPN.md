# Using moleproxy with Firefox and macOS

Use a WireGuard configuration from your own server or VPN provider. The examples below use a Proton VPN configuration. Set `QuantumResistance = false` in `[Interface]` of that WireGuard configuration to use standard WireGuard. For Mullvad VPN, see [Mullvad post-quantum tunnels](README.md#mullvad-post-quantum-tunnels).

## Set up separate SOCKS5 proxies for Firefox

Create a directory for your configs and startup scripts. The examples use `/Users/jonny/vpntabs`. For each VPN profile, save the WireGuard configuration as a separate file such as `ProtonUS.adblock.server.conf`. Then create a moleproxy configuration and startup script such as `ProtonUS.adblock.conf` and `ProtonUS.adblock.sh`.

### Configuration file

Use a unique port for each proxy. Set `Username` and `Password` if you want to enable proxy authentication.

```ini
# Link to the Downloaded config
WGConfig = /Users/jonny/vpntabs/ProtonUS.adblock.server.conf

# Used for firefox containers
[Socks5]
BindAddress = 127.0.0.1:25344 # Update the port here for each new server

# Socks5 authentication parameters, specifying username and password enables
# proxy authentication.
#Username = ...
# Avoid using spaces in the password field
#Password = ...
```

### Startup script

Set the executable path to where you built or installed moleproxy. Pass the proxy configuration you created above to `-c`.

```bash
#!/bin/bash
exec /Users/jonny/moleproxy/moleproxy -c /Users/jonny/vpntabs/ProtonUS.adblock.conf
```

Make the script executable with `chmod +x ~/vpntabs/ProtonUS.adblock.sh`.

### macOS LaunchAgent

To run it when you sign in, create `$HOME/Library/LaunchAgents/com.ProtonUS.adblock.plist`. Set `Label` to match the filename without `.plist` and set `Program` to the absolute path of your script.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.ProtonUS.adblock</string>
    <key>Program</key>
    <string>/Users/jonny/vpntabs/ProtonUS.adblock.sh</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
</dict>
</plist>
```

Load the agent for your login session. `RunAtLoad` starts the proxy when you load it.

```bash
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.ProtonUS.adblock.plist"
```

## Firefox setup

Create a Firefox container for the VPN. In your container proxy extension, select SOCKS5 and enter the listener address and port from your moleproxy configuration, plus the credentials if you enabled authentication.
