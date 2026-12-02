# WS-Discovery captures

Real messages for the WSD parser and proxy tests. Unless a note says otherwise, a file holds the
message as received or as published. MAC addresses and serial numbers were replaced with
documentation values (`00:00:5E:00:53:xx`); nothing else was changed.

`computer-*` files list `pub:Computer` in `Types` and get proxied. `camera-*` and `printer-*`
files carry routable `http://` IPv4 `XAddrs` and must cross unchanged.

## Captured here

Captured on 2026-12-04 in Docker, from a client sending a Windows-style `Probe` (`wsdp:Device`),
a `Resolve` and a WS-Transfer `Get`. The `.http` files are the raw responses.

- `computer-wsdd-0.9-*`: wsdd 0.9 (christgau/wsdd tag v0.9, `src/wsdd.py`), run as
  `wsdd.py -i eth0 -4 -n NAS-E2E -w WORKGROUP`. Its `Hello` has no `Types` and its `ProbeMatches`
  no `XAddrs`, so only the `ResolveMatches` gets proxied. HTTP/1.0, no `Content-Length`.
- `computer-wsdd2-1.8.7-*`: Debian 13 `wsdd2` 1.8.7+dfsg-1.2+b1, run as
  `wsdd2 -w -4 -i eth0 -H nas-e2e -N NAS-E2E -G WORKGROUP`. Its `Hello` has no `XAddrs`. Serves
  metadata on TCP 3702.

## Published elsewhere

- `computer-windows10-vm-hello.xml`: a Windows 10 VM, from a wsdd debug log,
  https://github.com/christgau/wsdd/issues/177#issuecomment-1556288081
- `computer-windows10-hello.xml`: a Windows 10 host, from a wsdd debug log,
  https://github.com/christgau/wsdd/issues/89#issuecomment-814969633
- `camera-hikvision-ds-2cd2432f-iw-probematches.xml`: https://github.com/microsoft/WSL/issues/1742
  (the listing from "a real Ubuntu machine", blockquote markers removed). MAC replaced.
- `camera-imou-ipc-a23-probematches.xml`: an Imou (Dahua) camera, from an ONVIF Device Manager log,
  https://github.com/Quedale/OnvifDeviceManager/issues/14#issuecomment-1919378033. Serial replaced.
- `camera-reolink-probematches.xml`: a Reolink RLC-420 or RLC-520, JSON-decoded from an ioBroker log,
  https://github.com/Haba1234/ioBroker.onvif/issues/10#issuecomment-619191726. MAC replaced.
- `camera-foscam-fi9821w-hello.xml`:
  https://github.com/ZoneMinder/zoneminder/issues/1290#issuecomment-200462126. MAC replaced.
- `camera-planet-ica-hm101-hello.xml`: https://github.com/christgau/wsdd/issues/226, likely
  reformatted by the reporter. Its endpoint address is not a UUID. MAC replaced.
- `printer-unknown-probematches.xml`: an unnamed printer, from the same ONVIF Device Manager log as
  the Imou camera.
- `printer-brother-mfc-l3740cdw-probematches.xml`: https://github.com/alexpevzner/sane-airscan/issues/377.
  MAC replaced.
- `printer-hp-m234sdw-probematches.xml`: https://github.com/alexpevzner/sane-airscan/issues/393. MAC
  replaced.
- `printer-epson-wf-2930-probematches.xml`: https://github.com/alexpevzner/sane-airscan/issues/357.
  MAC replaced.
- `printer-lexmark-mx310dn-probematches.xml`: https://github.com/alexpevzner/sane-airscan/issues/304,
  two matches in one message. MAC replaced.
- `printer-canon-iradv4545-probematches.xml`:
  https://github.com/alexpevzner/sane-airscan/issues/83#issuecomment-707428610, received over HTTP.
  MAC replaced.

The named printers' messages come from sane-airscan trace logs, which re-indent the XML. Element
names, prefixes and values are the device's, whitespace is not.
