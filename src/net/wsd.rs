//! WS-Discovery wire helpers: the group / port / TTL and a classifier sorting a SOAP-over-UDP
//! datagram into an announcement (`Hello` / `Bye`) or a search (`Probe` / `Resolve`) by its
//! WS-Addressing `Action`.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::net::http::url_host_ip;

use super::{is_link_local, is_never_a_peer};

pub(crate) const WSD_PORT: u16 = 3702;
/// A single hop onto the egress link, matching the link scope of the groups.
pub(crate) const WSD_TTL: u8 = 1;
/// Shared with SSDP, but WSD uses only the link-local IPv6 scope (no site-local `ff05::c`).
pub(crate) const WSD_GROUP_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
pub(crate) const WSD_GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x0c);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WsdKind {
    /// `Hello` or `Bye`.
    Announcement,
    /// `Probe` or `Resolve`.
    Search,
}

/// By the final path segment of the `Action` URI: the 2005/04 and 2009/01 namespaces differ only
/// in the prefix. `None` for a reply type (`ProbeMatches` / `ResolveMatches`, unicast and never on
/// the group), a missing `Action`, or junk.
pub(crate) fn classify(payload: &[u8]) -> Option<WsdKind> {
    match action_segment(payload)? {
        b"Hello" | b"Bye" => Some(WsdKind::Announcement),
        b"Probe" | b"Resolve" => Some(WsdKind::Search),
        _ => None,
    }
}

fn action_segment(payload: &[u8]) -> Option<&[u8]> {
    let (_, uri) = elements(payload).find(|(name, _)| name.eq_ignore_ascii_case(b"Action"))?;
    uri.rsplit(|&b| b == b'/').next().filter(|s| !s.is_empty())
}

/// At least one `XAddrs` URI, and every one a link-local or [`is_never_a_peer`] literal. A hostname
/// or unparseable URI reads as `false`: not provably dead.
pub(crate) fn advertises_only_unreachable(payload: &[u8]) -> bool {
    let mut saw_ip = false;
    for (_, uri) in xaddrs_uris(payload) {
        match url_host_ip(uri) {
            Some(ip) if is_link_local(ip) || is_never_a_peer(ip) => saw_ip = true,
            _ => return false,
        }
    }
    saw_ip
}

/// Every URI in every `XAddrs` element (a `ProbeMatches` carries one per `ProbeMatch`), with its
/// offset in `payload`.
fn xaddrs_uris(payload: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    let texts = elements(payload)
        .filter(|(name, _)| name.eq_ignore_ascii_case(b"XAddrs"))
        .map(|(_, text)| text);
    uris_with_offsets(payload, texts)
}

/// The `XAddrs` URIs of every `Hello`, `ProbeMatch` and `ResolveMatch` whose `Types` list a
/// `Computer`, with their offsets in `payload`. A `Bye`'s are left out: that device is leaving.
pub(crate) fn computer_xaddrs_uris(payload: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    // `None` outside a match, else whether its `Types` list a `Computer`.
    let mut computer = None;
    let texts = elements(payload).filter_map(move |(name, text)| {
        if [&b"Hello"[..], b"ProbeMatch", b"ResolveMatch"]
            .iter()
            .any(|tag| name.eq_ignore_ascii_case(tag))
        {
            computer = Some(false);
        } else if name.eq_ignore_ascii_case(b"Types") {
            computer = computer.map(|_| lists_computer(text));
        } else if name.eq_ignore_ascii_case(b"XAddrs") && computer == Some(true) {
            return Some(text);
        }
        None
    });
    uris_with_offsets(payload, texts)
}

/// By local name: the prefix is the sender's to choose (wsdd and Windows use `pub`).
fn lists_computer(types: &[u8]) -> bool {
    types
        .split(u8::is_ascii_whitespace)
        .any(|qname| qname.rsplit(|&b| b == b':').next() == Some(b"Computer"))
}

fn uris_with_offsets<'a>(
    payload: &'a [u8],
    texts: impl Iterator<Item = &'a [u8]>,
) -> impl Iterator<Item = (usize, &'a [u8])> {
    let base = payload.as_ptr().addr();
    texts
        .flat_map(|text| {
            text.split(u8::is_ascii_whitespace)
                .filter(|uri| !uri.is_empty())
        })
        .map(move |uri| (uri.as_ptr().addr() - base, uri))
}

/// Each start tag's local name (any prefix, any attributes; ONVIF sends `mustUnderstand`) and the
/// trimmed text up to the next tag. Scoped to tags, so a name in body text can't match.
fn elements(payload: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    let mut rest = payload;
    std::iter::from_fn(move || {
        loop {
            let open = rest.iter().position(|&b| b == b'<')?;
            rest = &rest[open + 1..];
            let close = rest.iter().position(|&b| b == b'>')?;
            let (tag, after) = rest.split_at(close);
            rest = &after[1..];
            // closing tag, XML declaration, comment/doctype
            if matches!(tag.first().copied(), Some(b'/' | b'?' | b'!')) {
                continue;
            }
            // self-closed: no text content
            if tag.last() == Some(&b'/') {
                continue;
            }
            let name = tag
                .split(|&b| b.is_ascii_whitespace() || b == b'/')
                .next()
                .unwrap_or(tag);
            let local = name.rsplit(|&b| b == b':').next().unwrap_or(name);
            let end = rest.iter().position(|&b| b == b'<').unwrap_or(rest.len());
            return Some((local, rest[..end].trim_ascii()));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::wsd_capture;

    /// The WS-Discovery Action namespaces: the 2005/04 draft (ONVIF) and the 2009/01 standard.
    const NS_2005: &str = "http://schemas.xmlsoap.org/ws/2005/04/discovery";
    const NS_2009: &str = "http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01";

    /// A minimal SOAP envelope carrying `action` as its WS-Addressing `Action`.
    fn envelope(action: &str) -> Vec<u8> {
        format!(
            "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" \
             xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\">\
             <s:Header>\
             <a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>\
             <a:Action>{action}</a:Action>\
             <a:MessageID>urn:uuid:0a-b</a:MessageID>\
             </s:Header><s:Body/></s:Envelope>"
        )
        .into_bytes()
    }

    #[test]
    fn probe_and_resolve_are_searches() {
        assert_eq!(
            classify(&envelope(&format!("{NS_2005}/Probe"))),
            Some(WsdKind::Search)
        );
        assert_eq!(
            classify(&envelope(&format!("{NS_2009}/Resolve"))),
            Some(WsdKind::Search)
        );
    }

    #[test]
    fn hello_and_bye_are_announcements() {
        assert_eq!(
            classify(&envelope(&format!("{NS_2005}/Hello"))),
            Some(WsdKind::Announcement)
        );
        assert_eq!(
            classify(&envelope(&format!("{NS_2009}/Bye"))),
            Some(WsdKind::Announcement)
        );
    }

    #[test]
    fn reply_types_are_not_classified() {
        // ProbeMatches / ResolveMatches are unicast replies; the segment must not collapse to the
        // Probe / Resolve prefix it starts with.
        assert_eq!(
            classify(&envelope(&format!("{NS_2005}/ProbeMatches"))),
            None
        );
        assert_eq!(
            classify(&envelope(&format!("{NS_2009}/ResolveMatches"))),
            None
        );
    }

    #[test]
    fn a_self_closed_action_yields_none() {
        // A self-closed `<a:Action/>` carries no URI. The text after it is the trap: it must not
        // be read as the element's content (a following tag already yielded an empty, filtered
        // segment, so only trailing text distinguishes the broken scan from the correct one).
        let msg = format!(
            "<s:Envelope><s:Header><a:Action/>{NS_2005}/Hello</s:Header><s:Body/></s:Envelope>"
        );
        assert_eq!(classify(msg.as_bytes()), None);
    }

    #[test]
    fn tolerates_prefixes_attributes_and_whitespace() {
        // No namespace prefix on the element.
        assert_eq!(
            classify(b"<Envelope><Header><Action>http://x/Probe</Action></Header></Envelope>"),
            Some(WsdKind::Search)
        );
        // An attribute on the Action tag (ONVIF sends mustUnderstand).
        assert_eq!(
            classify(
                b"<s:Header><a:Action a:mustUnderstand=\"1\">http://x/Hello</a:Action></s:Header>"
            ),
            Some(WsdKind::Announcement)
        );
        // Whitespace around the URI.
        assert_eq!(
            classify(b"<a:Action>  http://x/Bye  </a:Action>"),
            Some(WsdKind::Announcement)
        );
    }

    #[test]
    fn scoped_to_the_action_element() {
        // "Probe" in the body must not turn a Hello announcement into a search.
        assert_eq!(
            classify(
                b"<s:Header><a:Action>http://x/Hello</a:Action></s:Header>\
                  <s:Body><d:Types>dn:Probe</d:Types></s:Body>"
            ),
            Some(WsdKind::Announcement)
        );
    }

    #[test]
    fn junk_and_missing_action_are_none() {
        assert_eq!(classify(b""), None);
        assert_eq!(classify(b"not xml at all"), None);
        // A well-formed envelope with no Action element.
        assert_eq!(
            classify(b"<s:Envelope><s:Header><a:To>urn:x</a:To></s:Header></s:Envelope>"),
            None
        );
        // An SSDP M-SEARCH mistakenly on the WSD port carries no Action element.
        assert_eq!(classify(b"M-SEARCH * HTTP/1.1\r\nMX: 2\r\n\r\n"), None);
    }

    // --- Real on-the-wire messages, verbatim from captures and specs (see each provenance) ---

    /// OASIS WS-Discovery 1.1 spec (docs.oasis-open.org), 2009/01 namespace, ad hoc Hello. The
    /// Action URI is wrapped in whitespace, as the spec prints it.
    const HELLO_OASIS_2009: &str = r#"<s:Envelope
  xmlns:a="http://www.w3.org/2005/08/addressing"
  xmlns:d="http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01"
  xmlns:s="http://www.w3.org/2003/05/soap-envelope" >
  <s:Header>
    <a:Action>
      http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01/Hello
    </a:Action>
    <a:MessageID>
      urn:uuid:73948edc-3204-4455-bae2-7c7d0ff6c37c
    </a:MessageID>
    <a:To>urn:docs-oasis-open-org:ws-dd:ns:discovery:2009:01</a:To>
    <d:AppSequence InstanceId="1077004800" MessageNumber="1" />
  </s:Header>
  <s:Body>
    <d:Hello>
      <a:EndpointReference>
        <a:Address>
          urn:uuid:98190dc2-0890-4ef8-ac9a-5940995e6119
        </a:Address>
      </a:EndpointReference>
      <d:MetadataVersion>75965</d:MetadataVersion>
    </d:Hello>
  </s:Body>
</s:Envelope>"#;

    /// OASIS WS-Discovery 1.1 spec, 2009/01 namespace, ad hoc Bye.
    const BYE_OASIS_2009: &str = r#"<s:Envelope
    xmlns:a="http://www.w3.org/2005/08/addressing"
    xmlns:d="http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01"
    xmlns:s="http://www.w3.org/2003/05/soap-envelope" >
  <s:Header>
    <a:Action>
      http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01/Bye
    </a:Action>
    <a:MessageID>
      urn:uuid:337497fa-3b10-43a5-95c2-186461d72c9e
    </a:MessageID>
    <a:To>urn:docs-oasis-open-org:ws-dd:ns:discovery:2009:01</a:To>
    <d:AppSequence InstanceId="1077004800" MessageNumber="4" />
  </s:Header>
  <s:Body>
    <d:Bye>
      <a:EndpointReference>
        <a:Address>
          urn:uuid:98190dc2-0890-4ef8-ac9a-5940995e6119
        </a:Address>
      </a:EndpointReference>
    </d:Bye>
  </s:Body>
</s:Envelope>"#;

    /// Real ONVIF discovery Probe (docs.edgexfoundry.org device-onvif-camera), 2005/04 namespace,
    /// `soap-env:` envelope, `mustUnderstand="1"` on the Action.
    const PROBE_ONVIF_EDGEX: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope
        xmlns:soap-env="http://www.w3.org/2003/05/soap-envelope"
        xmlns:soap-enc="http://www.w3.org/2003/05/soap-encoding"
        xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">
    <soap-env:Header>
        <a:Action mustUnderstand="1">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action>
        <a:MessageID>uuid:a86f9421-b764-4256-8762-5ed0d8602a9c</a:MessageID>
        <a:ReplyTo>
            <a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address>
        </a:ReplyTo>
        <a:To mustUnderstand="1">urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>
    </soap-env:Header>
    <soap-env:Body>
        <Probe
                xmlns="http://schemas.xmlsoap.org/ws/2005/04/discovery"/>
    </soap-env:Body>
</soap-env:Envelope>"#;

    /// Resolve from Microsoft's `WsdApi` docs (learn.microsoft.com win32). Their docs render the
    /// namespaces as `https://`; the classifier only reads the final `/Resolve` segment.
    const RESOLVE_MS_WSDAPI: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<soap:Envelope
    xmlns:soap="https://www.w3.org/2003/05/soap-envelope"
    xmlns:wsa="https://schemas.xmlsoap.org/ws/2004/08/addressing"
    xmlns:wsd="https://schemas.xmlsoap.org/ws/2005/04/discovery">
<soap:Header>
    <wsa:To>
urn:schemas-xmlsoap-org:ws:2005:04:discovery
</wsa:To>
    <wsa:Action>
        https://schemas.xmlsoap.org/ws/2005/04/discovery/Resolve
    </wsa:Action>
    <wsa:MessageID>
        urn:uuid:38d1c3d9-8d73-4424-8861-6b7ee2af24d3
    </wsa:MessageID>
</soap:Header>
<soap:Body>
    <wsd:Resolve>
        <wsa:EndpointReference>
            <wsa:Address>
                urn:uuid:37f86d35-e6ac-4241-964f-1d9ae46fb366
            </wsa:Address>
        </wsa:EndpointReference>
    </wsd:Resolve>
</soap:Body>
</soap:Envelope>"#;

    /// Real Uniview IP-camera `ProbeMatches` capture (brownfinesecurity.com): genuine IP/MAC/ONVIF
    /// scopes, `SOAP-ENV:` prefix, `SOAP-ENV:mustUnderstand="true"`. The final segment is
    /// `ProbeMatches`, which must NOT collapse to a `Probe` search.
    const PROBEMATCHES_ONVIF_UNIVIEW: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<SOAP-ENV:Envelope
    xmlns:SOAP-ENV="http://www.w3.org/2003/05/soap-envelope"
    xmlns:SOAP-ENC="http://www.w3.org/2003/05/soap-encoding"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xmlns:xsd="http://www.w3.org/2001/XMLSchema"
    xmlns:xop="http://www.w3.org/2004/08/xop/include"
    xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
    xmlns:tns="http://schemas.xmlsoap.org/ws/2005/04/discovery"
    xmlns:dn="http://www.onvif.org/ver10/network/wsdl"
    xmlns:tds="http://www.onvif.org/ver10/device/wsdl"
    xmlns:wsa5="http://www.w3.org/2005/08/addressing">
    <SOAP-ENV:Header>
        <tns:AppSequence MessageNumber="10002" InstanceId="1"></tns:AppSequence>
        <wsa:MessageID>10002</wsa:MessageID>
        <wsa:RelatesTo>urn:uuid:a6ab1bb7-7d49-418d-ba2a-a7f930a7dce7</wsa:RelatesTo>
        <wsa:To SOAP-ENV:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:To>
        <wsa:Action SOAP-ENV:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsa:Action>
    </SOAP-ENV:Header>
    <SOAP-ENV:Body>
        <tns:ProbeMatches>
            <tns:ProbeMatch>
                <wsa:EndpointReference>
                    <wsa:Address>urn:uuid:00010010-0001-1020-8000-e4f14c776608</wsa:Address>
                </wsa:EndpointReference>
                <tns:Types>dn:NetworkVideoTransmitter tds:Device</tns:Types>
                <tns:Scopes>onvif://www.onvif.org/Profile/G onvif://www.onvif.org/Profile/Streaming onvif://www.onvif.org/Profile/T onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/type/audio_encoder onvif://www.onvif.org/max_resolution/2688*1520 onvif://www.onvif.org/register_status/offline  onvif://www.onvif.org/register_server/0.0.0.0:5060  onvif://www.onvif.org/regist_id/34020000001320000001  onvif://www.onvif.org/type/IPC onvif://www.onvif.org/manufacturer/NONE onvif://www.onvif.org/VideoSourceNumber/1 onvif://www.onvif.org/version/GIPC-B6215.1.68.NB.240617 onvif://www.onvif.org/serial/210235UEDW3247000013 onvif://www.onvif.org/macaddr/e4f14c776608  onvif://www.onvif.org/hardware/SC-3243-IWPS-F28 onvif://www.onvif.org/location/  onvif://www.onvif.org/name/SC-3243-IWPS-F28 </tns:Scopes>
                <tns:XAddrs>http://192.168.100.26:80/onvif/device_service</tns:XAddrs>
                <tns:MetadataVersion>1</tns:MetadataVersion>
            </tns:ProbeMatch>
        </tns:ProbeMatches>
    </SOAP-ENV:Body>
</SOAP-ENV:Envelope>"#;

    /// `ResolveMatches` from Microsoft's `WsdApi` docs: the `ResolveMatches` segment must not collapse
    /// to a `Resolve` search.
    const RESOLVEMATCHES_MS_WSDAPI: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<soap:Envelope
    xmlns:soap="https://www.w3.org/2003/05/soap-envelope"
    xmlns:wsa="https://schemas.xmlsoap.org/ws/2004/08/addressing"
    xmlns:wsd="https://schemas.xmlsoap.org/ws/2005/04/discovery"
    xmlns:wsdp="https://schemas.xmlsoap.org/ws/2006/02/devprof">
<soap:Header>
    <wsa:To>
        https://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous
    </wsa:To>
    <wsa:Action>
        https://schemas.xmlsoap.org/ws/2005/04/discovery/ResolveMatches
    </wsa:Action>
    <wsa:MessageID>
        urn:uuid:64ddd01c-b0d6-4afd-aba6-6f1f161ce9d4
    </wsa:MessageID>
    <wsa:RelatesTo>
        urn:uuid:38d1c3d9-8d73-4424-8861-6b7ee2af24d3
    </wsa:RelatesTo>
    <wsd:AppSequence InstanceId="1"
        SequenceId="urn:uuid:369a7d7b-5f87-48a4-aa9a-189edf2a8772"
        MessageNumber="6">
    </wsd:AppSequence>
</soap:Header>
<soap:Body>
    <wsd:ResolveMatches>
        <wsd:ResolveMatch>
            <wsa:EndpointReference>
                <wsa:Address>
                    urn:uuid:37f86d35-e6ac-4241-964f-1d9ae46fb366
                </wsa:Address>
            </wsa:EndpointReference>
            <wsd:Types>wsdp:Device</wsd:Types>
            <wsd:XAddrs>
                https://192.168.0.2:5357/37f86d35-e6ac-4241-964f-1d9ae46fb366
            </wsd:XAddrs>
            <wsd:MetadataVersion>2</wsd:MetadataVersion>
        </wsd:ResolveMatch>
    </wsd:ResolveMatches>
</soap:Body>
</soap:Envelope>"#;

    /// A Hello body carrying the given `XAddrs` text.
    fn hello_with_xaddrs(xaddrs: &str) -> Vec<u8> {
        format!(
            "<s:Envelope><s:Header><a:Action>http://x/Hello</a:Action></s:Header>\
             <s:Body><d:Hello><d:XAddrs>{xaddrs}</d:XAddrs></d:Hello></s:Body></s:Envelope>"
        )
        .into_bytes()
    }

    #[test]
    fn suppresses_only_unreachable_xaddrs() {
        assert!(advertises_only_unreachable(&hello_with_xaddrs(
            "http://169.254.1.5:5357/dev"
        )));
        assert!(advertises_only_unreachable(&hello_with_xaddrs(
            "http://[fe80::1]:5357/a http://169.254.2.2:5357/a"
        )));
        // WSDAPI advertises zoned link-local XAddrs.
        assert!(advertises_only_unreachable(&hello_with_xaddrs(
            "http://[fe80::1%25eth0]:5357/a"
        )));
        // The never-a-peer classes suppress like link-local.
        assert!(advertises_only_unreachable(&hello_with_xaddrs(
            "http://127.0.0.1:5357/dev"
        )));
        assert!(advertises_only_unreachable(&hello_with_xaddrs(
            "http://0.0.0.0:5357/a http://[fe80::1]:5357/a"
        )));
        // One routable address, a hostname, or an unparseable URI rescues the message.
        assert!(!advertises_only_unreachable(&hello_with_xaddrs(
            "http://[fe80::1]:5357/a http://192.168.1.5:5357/a"
        )));
        assert!(!advertises_only_unreachable(&hello_with_xaddrs(
            "http://169.254.1.5:5357/a http://printer.local:5357/a"
        )));
        assert!(!advertises_only_unreachable(&hello_with_xaddrs("")));
    }

    #[test]
    fn every_xaddrs_element_counts() {
        // A ProbeMatches carries one XAddrs per ProbeMatch: all must be link-local to suppress.
        let two = |first: &str, second: &str| {
            format!(
                "<s:Body><d:ProbeMatch><d:XAddrs>{first}</d:XAddrs></d:ProbeMatch>\
                 <d:ProbeMatch><d:XAddrs>{second}</d:XAddrs></d:ProbeMatch></s:Body>"
            )
            .into_bytes()
        };
        assert!(advertises_only_unreachable(&two(
            "http://169.254.1.5:5357/a",
            "http://[fe80::2]:5357/b"
        )));
        assert!(!advertises_only_unreachable(&two(
            "http://169.254.1.5:5357/a",
            "http://10.0.0.2:5357/b"
        )));
    }

    #[test]
    fn xaddrs_uris_spans_every_element_with_offsets() {
        let msg =
            b"<d:ProbeMatch><d:XAddrs> http://10.0.0.5:5357/a\thttps://10.0.0.5/b </d:XAddrs>\
            </d:ProbeMatch><d:ProbeMatch><d:XAddrs>http://10.0.0.6/c</d:XAddrs></d:ProbeMatch>";
        let uris: Vec<(usize, &[u8])> = xaddrs_uris(msg).collect();
        let expected: [&[u8]; 3] = [
            b"http://10.0.0.5:5357/a",
            b"https://10.0.0.5/b",
            b"http://10.0.0.6/c",
        ];
        assert_eq!(
            uris.iter().map(|&(_, uri)| uri).collect::<Vec<_>>(),
            expected
        );
        for (offset, uri) in uris {
            assert_eq!(&msg[offset..offset + uri.len()], uri);
        }
    }

    #[test]
    fn computer_xaddrs_uris_takes_only_computer_matches() {
        let msg = b"<d:ProbeMatches>\
            <d:ProbeMatch><d:Types>dn:NetworkVideoTransmitter</d:Types>\
            <d:XAddrs>http://10.0.0.7/onvif</d:XAddrs></d:ProbeMatch>\
            <d:ProbeMatch><d:Types>wsdp:Device x:Computer</d:Types>\
            <d:XAddrs>http://10.0.0.5:5357/a</d:XAddrs></d:ProbeMatch>\
            <d:ProbeMatch><d:XAddrs>http://10.0.0.6/b</d:XAddrs></d:ProbeMatch>\
            </d:ProbeMatches>";
        let uris: Vec<(usize, &[u8])> = computer_xaddrs_uris(msg).collect();
        let expected: [&[u8]; 1] = [b"http://10.0.0.5:5357/a"];
        assert_eq!(
            uris.iter().map(|&(_, uri)| uri).collect::<Vec<_>>(),
            expected
        );
        let (offset, uri) = uris[0];
        assert_eq!(&msg[offset..offset + uri.len()], uri);
    }

    #[test]
    fn non_computer_messages_offer_no_xaddrs() {
        let bye = b"<d:Bye><d:Types>pub:Computer</d:Types>\
            <d:XAddrs>http://10.0.0.5:5357/a</d:XAddrs></d:Bye>";
        for msg in [
            &bye[..],
            PROBEMATCHES_ONVIF_UNIVIEW.as_bytes(),
            RESOLVEMATCHES_MS_WSDAPI.as_bytes(),
        ] {
            assert_eq!(
                computer_xaddrs_uris(msg).count(),
                0,
                "{}",
                msg.escape_ascii()
            );
        }
    }

    #[test]
    fn real_computers_offer_their_xaddrs() {
        const WSDD: &[u8] = b"http://10.88.0.3:5357/bd2a7b5f-c94d-518e-ac1d-4eea40245664";
        const WSDD2: &[u8] = b"http://10.88.0.3:3702/6da9aafd-ea99-4267-b317-2fac36d94f64";
        const WINDOWS_VM: &[u8] =
            b"http://192.168.1.187:5357/e93d3f92-f8b1-4534-bc13-9dd167758003/";
        const WINDOWS: &[u8] = b"http://10.0.30.109:5357/2fcf207f-ff99-4f19-9eaa-c63431e62f77/";
        for ((name, msg), expected) in [
            // wsdd's Hello lists no Types and its ProbeMatches no XAddrs: a client resolves.
            (wsd_capture!("computer-wsdd-0.9-hello.xml"), None),
            (wsd_capture!("computer-wsdd-0.9-probematches.xml"), None),
            (
                wsd_capture!("computer-wsdd-0.9-resolvematches.xml"),
                Some(WSDD),
            ),
            (wsd_capture!("computer-wsdd2-1.8.7-hello.xml"), None),
            (
                wsd_capture!("computer-wsdd2-1.8.7-probematches.xml"),
                Some(WSDD2),
            ),
            (
                wsd_capture!("computer-wsdd2-1.8.7-resolvematches.xml"),
                Some(WSDD2),
            ),
            (
                wsd_capture!("computer-windows10-vm-hello.xml"),
                Some(WINDOWS_VM),
            ),
            (wsd_capture!("computer-windows10-hello.xml"), Some(WINDOWS)),
        ] {
            let uris: Vec<&[u8]> = computer_xaddrs_uris(msg).map(|(_, uri)| uri).collect();
            assert_eq!(uris, Vec::from_iter(expected), "{name}");
        }
    }

    #[test]
    fn real_cameras_and_printers_offer_no_xaddrs() {
        for (name, msg) in [
            wsd_capture!("camera-hikvision-ds-2cd2432f-iw-probematches.xml"),
            wsd_capture!("camera-imou-ipc-a23-probematches.xml"),
            wsd_capture!("camera-reolink-probematches.xml"),
            wsd_capture!("camera-foscam-fi9821w-hello.xml"),
            wsd_capture!("camera-planet-ica-hm101-hello.xml"),
            wsd_capture!("printer-unknown-probematches.xml"),
            wsd_capture!("printer-brother-mfc-l3740cdw-probematches.xml"),
            wsd_capture!("printer-hp-m234sdw-probematches.xml"),
            wsd_capture!("printer-epson-wf-2930-probematches.xml"),
            wsd_capture!("printer-lexmark-mx310dn-probematches.xml"),
            wsd_capture!("printer-canon-iradv4545-probematches.xml"),
        ] {
            assert!(
                xaddrs_uris(msg).any(|(_, uri)| {
                    uri.starts_with(b"http://") && url_host_ip(uri).is_some_and(|ip| ip.is_ipv4())
                }),
                "{name} has an http IPv4 XAddrs a computer would get proxied"
            );
            assert_eq!(computer_xaddrs_uris(msg).count(), 0, "{name}");
        }
    }

    #[test]
    fn messages_without_xaddrs_are_not_suppressed() {
        // Resolution then happens via Resolve; there is no advertised endpoint to judge.
        assert!(!advertises_only_unreachable(HELLO_OASIS_2009.as_bytes()));
        assert!(!advertises_only_unreachable(b""));
        // Real replies carrying routable XAddrs (http and https).
        assert!(!advertises_only_unreachable(
            PROBEMATCHES_ONVIF_UNIVIEW.as_bytes()
        ));
        assert!(!advertises_only_unreachable(
            RESOLVEMATCHES_MS_WSDAPI.as_bytes()
        ));
    }

    #[test]
    fn classifies_real_on_the_wire_messages() {
        let cases: &[(&str, Option<WsdKind>)] = &[
            (HELLO_OASIS_2009, Some(WsdKind::Announcement)),
            (BYE_OASIS_2009, Some(WsdKind::Announcement)),
            (PROBE_ONVIF_EDGEX, Some(WsdKind::Search)),
            (RESOLVE_MS_WSDAPI, Some(WsdKind::Search)),
            (PROBEMATCHES_ONVIF_UNIVIEW, None),
            (RESOLVEMATCHES_MS_WSDAPI, None),
        ];
        for (msg, expected) in cases {
            assert_eq!(classify(msg.as_bytes()), *expected, "misclassified: {msg}");
        }
    }
}
