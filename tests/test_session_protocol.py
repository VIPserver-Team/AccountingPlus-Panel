from ng.radius.protocol import classify_access_protocol


def test_service_names_map_and_addresses_do_not():
    assert classify_access_protocol(called_station_id="sstp-in1") == "sstp"
    assert classify_access_protocol(called_station_id="ovpn") == "openvpn"
    assert classify_access_protocol(nas_port_id="<l2tp-server>") == "l2tp"
    assert classify_access_protocol(called_station_id="192.168.63.1", nas_port_type="Virtual",
                                    service_type="Framed-User") == ""
    assert classify_access_protocol(connect_info="pppoe", called_station_id="10.0.0.1") == "pppoe"
    assert classify_access_protocol() == ""
