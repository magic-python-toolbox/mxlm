#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Correction-call response body; message headers and trajectory formatting live outside it."""

import mximport

with mximport.inpkg():
    from .deepseek_v4 import DeepSeekV4ResponseTemplate


class CorrectionCallResponseTemplate(DeepSeekV4ResponseTemplate):
    """Readable response-body format for correction-model context.

    Reuse DeepSeek's parameter blocks so multiline strings and code stay literal rather
    than JSON-escaped. str="1" marks a string, while str="0" holds a JSON value, allowing
    parsing without the policy tool schema. These are XML-like protocol markers, not a
    general XML serializer: string bodies are not XML-escaped either.

    Explicit reasoning/content tags separate payload whitespace from formatting and
    distinguish an absent channel from an empty one. The message-end marker denotes
    completion independently of channel closure.

    A call's original id, when present, follows its name in the header. Missing ids are
    not synthesized, and the final name/id/arguments channel can remain partial.

    Only the response body belongs here, not including message headers, user/tool messages
     and multimodal trajectory formatting.
    """

    default_name_or_path = "onpanda/correction-call"
    namespace = "｜CM｜"
    tool_call_tag_name = "function"
    parameter_tag_name = "item"
    parameter_key_attribute = "key"
    string_attribute = "str"
    string_values = ("0", "1")
    reasoning_begin_marker = "".join(["<", namespace, "reasoning>"])
    reasoning_end_marker = "".join(["</", namespace, "reasoning>"])
    content_begin_marker = "".join(["<", namespace, "content>"])
    content_end_marker = "".join(["</", namespace, "content>"])
    reasoning_content_separator = "\n"
    content_tool_calls_separator = "\n"
    eos = "".join(["</", namespace, "message>"])
    emit_eos = True
    preserve_tool_call_ids = True

    @staticmethod
    def match(response_template=None):
        return (
            (response_template or {}).get("name_or_path") or ""
        ).lower() == "onpanda/correction-call"

    def parse(self, text, messages=None, tools=None, finish_reason=None):
        # A recognizable but unfinished protocol marker is not channel text.
        marker_start = max(
            text.rfind("<" + self.namespace), text.rfind("</" + self.namespace)
        )
        if marker_start != -1:
            suffix = text[marker_start:]
            if any(
                marker.startswith(suffix) and marker != suffix
                for marker in (
                    self.reasoning_begin_marker,
                    self.reasoning_end_marker,
                    self.content_begin_marker,
                    self.content_end_marker,
                    self.tool_calls_begin,
                    self.tool_calls_end,
                    self.invoke_prefix,
                    self.invoke_prefix + 'id="',
                    self.invoke_prefix + 'name="',
                    self.invoke_end,
                    self.parameter_prefix,
                    self.parameter_end,
                    self.eos,
                )
            ):
                text = text[:marker_start]
        return super().parse(
            text, messages=messages, tools=tools, finish_reason=finish_reason
        )


if __name__ == "__main__":
    import json
    from copy import deepcopy

    with mximport.inpkg():
        from . import (
            build_response_template,
            build_messages_location,
            build_templated_char_index,
        )
        from .consistency import template_test_trajectory

    template = build_response_template(dict(name_or_path="onpanda/correction-call"))
    assert type(template).__name__ == "CorrectionCallResponseTemplate"
    assert not template.match(dict(name_or_path="onpanda/CM"))
    assert template.apply({})["templated_prompt"] == ""
    assert template.parse("") == {}

    cm = "｜CM｜"
    message = dict(
        role="assistant",
        reasoning="think\n\n",
        content="answer <>&\n\n",
        tool_calls=[
            dict(
                id="call-1",
                function=dict(
                    name="read_file",
                    arguments='{"path": "line1\\nline2\\n", "limit": 10}',
                ),
            )
        ],
        finish_reason="tool_calls",
    )
    expected = (
        f"<{cm}reasoning>think\n\n</{cm}reasoning>\n"
        f"<{cm}content>answer <>&\n\n</{cm}content>\n"
        f'<{cm}tool_calls>\n<{cm}function name="read_file" id="call-1">\n'
        f'<{cm}item key="path" str="1">line1\nline2\n</{cm}item>\n'
        f'<{cm}item key="limit" str="0">10</{cm}item>\n'
        f"</{cm}function>\n</{cm}tool_calls>\n</{cm}message>"
    )
    assert template.apply(message)["templated_prompt"] == expected
    parsed = template.parse(expected)
    assert parsed["reasoning"] == message["reasoning"]
    assert parsed["content"] == message["content"]
    assert parsed["finish_reason"] == "tool_calls"
    assert parsed["tool_calls"][0]["id"] == message["tool_calls"][0]["id"]
    assert parsed["tool_calls"][0]["function"] == message["tool_calls"][0]["function"]
    assert template.apply(parsed)["templated_prompt"] == expected
    assert template.parse(expected, finish_reason="length")["finish_reason"] == "length"

    # Channel presence matters even when the channel has no text yet.
    for message in (
        dict(role="assistant"),
        dict(role="assistant", reasoning=""),
        dict(role="assistant", content=""),
        dict(role="assistant", reasoning="think\n", content=""),
        dict(role="assistant", reasoning="think\n", finish_reason="reasoning_end"),
        dict(role="assistant", content="answer\n"),
        dict(role="assistant", content="", finish_reason="stop"),
        dict(role="assistant", tool_calls=[{}]),
        dict(role="assistant", tool_calls=[dict(function=dict(name="read_fi"))]),
    ):
        text = template.apply(message)["templated_prompt"]
        parsed = template.parse(text)
        assert template.apply(parsed)["templated_prompt"] == text, (message, parsed)
        if "content" in message:
            assert parsed["content"] == message["content"]
        else:
            assert "content" not in parsed
    content_text = (
        template.content_begin_marker + "answer\n" + template.content_end_marker
    )
    assert "finish_reason" not in template.parse(content_text)
    assert template.parse(content_text + "\n" + template.eos)["finish_reason"] == "stop"
    for channel, begin, end in (
        ("reasoning", template.reasoning_begin_marker, template.reasoning_end_marker),
        ("content", template.content_begin_marker, template.content_end_marker),
    ):
        parsed = template.parse(begin + "body\n" + template.eos)
        assert parsed[channel] == "body\n" and parsed["finish_reason"] == "stop"
        assert template.parse(begin + "body\n" + end[:-1])[channel] == "body\n"
        for literal in ("<", "</", "</｜C", "</｜CM｜unknown"):
            assert (
                template.parse(begin + "body\n" + literal)[channel]
                == "body\n" + literal
            )

    # Partial tags must not turn already parsed tool arguments back into raw markup.
    tool_prefix = (
        template.tool_calls_begin
        + "\n"
        + template.invoke_prefix
        + 'name="read_file" id="call-markers">\n'
        + template.parameter_prefix
        + 'path" str="1">abc'
    )
    for suffix in (
        template.parameter_end[:-1],
        template.parameter_end + "\n" + template.invoke_end[:-1],
        template.parameter_end + "\n" + template.parameter_prefix[:-1],
    ):
        arguments = template.parse(tool_prefix + suffix)["tool_calls"][0]["function"][
            "arguments"
        ]
        assert arguments in ('{"path": "abc', '{"path": "abc", '), arguments

    # No schema is needed to recover JSON types from str="0".
    message = deepcopy(template_test_trajectory["messages"][4])
    message["tool_calls"][1].pop("id")
    message["tool_calls"][2]["id"] = ""
    text = template.apply(message)["templated_prompt"]
    parsed = template.parse(text)
    for original, recovered in zip(message["tool_calls"], parsed["tool_calls"]):
        assert ("id" in recovered) == ("id" in original)
        assert recovered.get("id") == original.get("id")
        assert json.loads(original["function"]["arguments"]) == json.loads(
            recovered["function"]["arguments"]
        )
    assert template.apply(parsed)["templated_prompt"] == text
    for arguments in (
        '{"pa',
        '{"path"',
        '{"path": "line1\\n',
        '{"limit": 1',
        '{"flag": true',
        '{"obj": {"a": 1}',
        "{}",
    ):
        message = dict(
            role="assistant",
            tool_calls=[dict(function=dict(name="read_file", arguments=arguments))],
        )
        text = template.apply(message)["templated_prompt"]
        parsed = template.parse(text)
        assert "id" not in parsed["tool_calls"][0]
        assert template.apply(parsed)["templated_prompt"] == text

    # The last present channel stays open; absent and empty ids are distinct.
    for tool_call in (
        dict(id=""),
        dict(id="call-"),
        dict(id="", function=dict(name="rea")),
        dict(id="call-1", function=dict(name="")),
        dict(id="call-1", function=dict(name="read_fi")),
        dict(id="call-1", function=dict(name="read", arguments='{"path": "/tm')),
    ):
        text = template.apply(dict(role="assistant", tool_calls=[tool_call]))[
            "templated_prompt"
        ]
        parsed = template.parse(text)
        recovered = parsed["tool_calls"][0]
        assert {
            key: value
            for key, value in recovered.items()
            if key not in ("type", "index")
        } == tool_call
        assert template.apply(parsed)["templated_prompt"] == text

    message = dict(
        role="assistant",
        reasoning="think\n",
        content="answer\n",
        tool_calls=[
            dict(
                id="call-mapping",
                function=dict(name="write", arguments='{"text": "a\\n\\u4e2d"}'),
            )
        ],
        finish_reason="tool_calls",
    )
    applied = dict(template.apply(message), message_index=0, message=message)
    assert [
        mapping["key_path"] for mapping in applied["key_path_prompt_mapping"][2:4]
    ] == [
        ["tool_calls", 0, "function", "name"],
        ["tool_calls", 0, "id"],
    ]
    for mapping in applied["key_path_prompt_mapping"]:
        for offset in range(mapping["text_end"] - mapping["text_start"]):
            index = mapping["text_start"] + offset
            location = build_messages_location(applied, index)
            expected_index = (
                mapping["channel_boundaries"][offset]
                if "channel_boundaries" in mapping
                else mapping["channel_start"] + offset
            )
            assert location["path_keys"] == [0] + mapping["key_path"]
            assert location["char_index"] == expected_index
            assert build_templated_char_index(applied, location) == index
    # A cut in the name must not introduce the following id or arguments.
    text = applied["templated_prompt"][
        : applied["key_path_prompt_mapping"][2]["text_start"] + 2
    ]
    parsed = template.parse(text)
    assert parsed["tool_calls"][0]["function"] == dict(name="wr")
    assert "id" not in parsed["tool_calls"][0]
    assert template.apply(parsed)["templated_prompt"] == text
    # Cuts in an id retain the preceding name but do not start arguments.
    id_mapping = applied["key_path_prompt_mapping"][3]
    for length in (0, 4, len(message["tool_calls"][0]["id"])):
        text = applied["templated_prompt"][: id_mapping["text_start"] + length]
        parsed = template.parse(text)
        assert parsed["tool_calls"][0]["id"] == message["tool_calls"][0]["id"][:length]
        assert parsed["tool_calls"][0]["function"] == dict(name="write")
        assert template.apply(parsed)["templated_prompt"] == text
    for attribute in ('id="', 'name="'):
        text = (
            template.tool_calls_begin + "\n" + template.invoke_prefix + attribute[:-1]
        )
        assert template.parse(text)["tool_calls"] == [{}]
    print(
        "CorrectionCallResponseTemplate passed: protocol, finish reasons, whitespace, partials, and mappings"
    )
