"""Devices with the same exported name get separate MQTT sensors."""

import json

from iotaudit.ha import device_unique_id, ha_mqtt_messages, ha_summary, redact_summary


def _devices():
    return [
        {"ip": "192.0.2.1", "vendor": "Example", "grade": "A"},
        {"ip": "192.0.2.2", "vendor": "Example", "grade": "F"},
        {"ip": "192.0.2.3", "vendor": "Example", "grade": "C"},
    ]


def test_redacted_devices_with_same_name_keep_separate_mqtt_data():
    devices = _devices()
    summary = redact_summary(ha_summary(devices), devices)
    messages = ha_mqtt_messages(summary)
    topics = [topic for topic, _, _ in messages]
    assert len(topics) == len(set(topics))
    states = {
        topic.rsplit("/", 1)[0]: json.loads(payload)
        for topic, payload, _ in messages if topic.endswith("/state")
    }
    assert sorted(s["grade"] for s in states.values()) == ["A", "C", "F"]
    configs = [json.loads(p) for t, p, _ in messages if t.endswith("/config") and "/device/" in p]
    assert len(configs) == 3
    assert len({c["unique_id"] for c in configs}) == 3
    assert len({c["name"] for c in configs}) == 3
    by_topic = {t: p for t, p, _ in messages}
    for config in configs:
        state = json.loads(by_topic[config["json_attributes_topic"]])
        assert by_topic[config["state_topic"]] == state["grade"]
    assert all(device["ip"] not in json.dumps(messages) for device in devices)
    assert messages == ha_mqtt_messages(summary)


def test_numbered_identifier_does_not_take_another_devices_identifier():
    rows = [
        {"name": "a", "ip": "x"},
        {"name": "a", "ip": "x"},
        {"name": "a_x", "ip": "2"},
    ]
    assert device_unique_id(rows[2], 2) == "iotaudit_a_x_2"
    messages = ha_mqtt_messages({"device_list": rows}, discovery=False)
    topics = [t for t, _, _ in messages]
    assert len(topics) == len(set(topics))
    grades = [t for t in topics if t.endswith("/grade") and "/device/" in t]
    assert grades == [
        "iotaudit/device/iotaudit_a_x/grade",
        "iotaudit/device/iotaudit_a_x_3/grade",
        "iotaudit/device/iotaudit_a_x_2/grade",
    ]


def test_distinct_devices_keep_their_existing_mqtt_identifiers():
    summary = ha_summary(_devices())
    messages = ha_mqtt_messages(summary)
    for i, row in enumerate(summary["device_list"]):
        uid = device_unique_id(row, i)
        assert any(t == f"iotaudit/device/{uid}/grade" for t, _, _ in messages)
