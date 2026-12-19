### Changed

- iroh-interface no longer adds rules to the host firewall to block Tailscale traffic to
  mesh addresses or to check mesh SSH reachability. Configure the host firewall
  yourself, for example with nftables on NixOS.
