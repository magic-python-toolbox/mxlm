"""Offline regression cases for structured continuation; run this file directly."""

if __name__ == "__main__":
    from copy import deepcopy
    from types import SimpleNamespace
    from unittest.mock import Mock

    from mxlm import AgentSession, ChatAPI
    from mxlm.response_templates import (
        DeepSeekV4ResponseTemplate,
        Qwen3p5ResponseTemplate,
    )

    chat = ChatAPI(model="deployment", name_or_path="Qwen/Qwen3.5-35B-A3B")
    assert isinstance(chat.response_template, Qwen3p5ResponseTemplate)
    assert "name_or_path" not in chat.default_kwargs
    assert ChatAPI(model="unknown").response_template is None
    assert isinstance(
        ChatAPI(model="deepseek-ai/DeepSeek-V4-Flash").response_template,
        DeepSeekV4ResponseTemplate,
    )
    user = dict(role="user", content="q")

    # Echo changes the wire response, not the complete-message trajectory contract.
    for echo in (False, True):
        trajectory = dict(
            messages=[user, dict(role="assistant", reasoning_content="start")]
        )
        original = deepcopy(trajectory)
        prefix = chat.response_template.apply(
            dict(role="assistant", reasoning="start")
        )["templated_prompt"]
        response = dict(
            choices=[
                dict(
                    message=dict(
                        role="assistant",
                        reasoning_content=" end",
                        content=prefix + "answer" if echo else "answer",
                    ),
                    finish_reason="stop",
                    logprobs={"content": []},
                )
            ],
            usage=dict(completion_tokens=3),
        )
        chat.client.chat.completions.create = Mock(
            return_value=SimpleNamespace(dict=lambda: deepcopy(response))
        )
        result = chat(
            trajectory, continue_final_message=True, echo=echo, return_traj=True
        )
        assert result["trajectory"]["messages"] == [
            user,
            dict(
                role="assistant",
                reasoning="start end",
                content="answer",
                finish_reason="stop",
            ),
        ]
        assert result["new_message_count"] == 1
        assert result["response"] == dict(response, protocol="openai_chat")
        assert trajectory == original
        request = chat.client.chat.completions.create.call_args.kwargs
        assert request["messages"][-1] == dict(role="assistant", content=prefix)
        assert request["add_generation_prompt"] is False
        assert request["skip_special_tokens"] is False

    # Only explicit empty reasoning with a stopped content suffix closes open reasoning.
    for model in ("Qwen/Qwen3.5-35B-A3B", "deepseek-ai/DeepSeek-V4-Flash"):
        chat = ChatAPI(model=model)
        for echo in (False, True):
            for reasoning_fields, finish_reason, content, expected in (
                (
                    dict(reasoning=""),
                    "stop",
                    "answer",
                    dict(reasoning="start", content="answer"),
                ),
                (
                    dict(reasoning_content=""),
                    "stop",
                    "answer",
                    dict(reasoning="start", content="answer"),
                ),
                ({}, "stop", "answer", dict(reasoning="startanswer")),
                (
                    dict(reasoning=None, reasoning_content=None),
                    "stop",
                    "answer",
                    dict(reasoning="startanswer"),
                ),
                (
                    dict(reasoning_content=""),
                    "length",
                    "answer",
                    dict(reasoning="startanswer"),
                ),
                (
                    dict(reasoning_content=""),
                    "tool_calls",
                    "answer",
                    dict(reasoning="startanswer"),
                ),
                (dict(reasoning_content=""), "stop", "", dict(reasoning="start")),
            ):
                partial = dict(role="assistant", reasoning="start")
                prefix = chat.response_template.apply(partial)["templated_prompt"]
                response = dict(
                    choices=[
                        dict(
                            message=dict(
                                role="assistant",
                                content=prefix + content if echo else content,
                                **reasoning_fields,
                            ),
                            finish_reason=finish_reason,
                        )
                    ]
                )
                chat.client.chat.completions.create = Mock(
                    return_value=SimpleNamespace(dict=lambda: deepcopy(response))
                )
                result = chat(
                    [user, partial],
                    continue_final_message=True,
                    echo=echo,
                    return_traj=True,
                )
                assert result["trajectory"]["messages"][-1] == dict(
                    role="assistant", finish_reason=finish_reason, **expected
                ), (model, echo, reasoning_fields, finish_reason, result)
                assert result["response"] == dict(response, protocol="openai_chat")

    plain = ChatAPI(model="unknown")
    plain.client.chat.completions.create = Mock(
        return_value=SimpleNamespace(
            dict=lambda: dict(
                choices=[
                    dict(
                        message=dict(role="assistant", content="wer"),
                        finish_reason="stop",
                    )
                ]
            )
        )
    )
    for empty_fields in ({}, dict(reasoning="", reasoning_content="", tool_calls=[])):
        assert (
            plain(
                [user, dict(role="assistant", content="ans", **empty_fields)],
                continue_final_message=True,
            )
            == "answer"
        )
    for partial in (dict(reasoning="thinking"), dict(tool_calls=[{}])):
        try:
            plain(
                [user, dict(role="assistant", content="", **partial)],
                continue_final_message=True,
            )
        except AssertionError as error:
            assert "name_or_path" in str(error)
        else:
            raise AssertionError(
                "Unknown structured continuation must fail before the request"
            )
    assert plain.client.chat.completions.create.call_count == 2

    # A content-only partial still uses its model's response template.
    deepseek = ChatAPI(model="deepseek-ai/DeepSeek-V4-Flash")
    deepseek.client.chat.completions.create = Mock(
        return_value=SimpleNamespace(
            dict=lambda: dict(
                choices=[
                    dict(
                        message=dict(
                            role="assistant", content="!", reasoning_content=""
                        ),
                        finish_reason="stop",
                    )
                ]
            )
        )
    )
    assert (
        deepseek(
            [user, dict(role="assistant", content="answer")],
            continue_final_message=True,
        )
        == "answer!"
    )
    assert deepseek.client.chat.completions.create.call_args.kwargs["messages"][
        -1
    ] == dict(role="assistant", content="</think>answer", prefix=True)

    # Complete an unfinished call before AgentSession dispatches it, then resume normal rollout.
    chat = ChatAPI(model="Qwen/Qwen3.5-35B-A3B")
    tools = [
        dict(
            type="function",
            function=dict(
                name="read",
                parameters=dict(
                    type="object", properties=dict(path=dict(type="string"))
                ),
            ),
        )
    ]
    trajectory = dict(
        tools=tools,
        messages=[
            user,
            dict(
                role="assistant",
                tool_calls=[
                    dict(function=dict(name="read", arguments='{"path": "/tm'))
                ],
            ),
        ],
    )
    responses = [
        dict(role="assistant", content="p\n</parameter>\n</function>\n</tool_call>"),
        dict(role="assistant", content="done"),
    ]
    chat.client.chat.completions.create = Mock(
        side_effect=lambda **kwargs: SimpleNamespace(
            dict=lambda: dict(
                choices=[dict(message=responses.pop(0), finish_reason="stop")]
            )
        )
    )
    read = Mock(return_value="file content")
    with AgentSession(chat, trajectory, {"read": read}) as agent:
        result = agent.run_agentic_loop(continue_final_message=True, max_turns=2)
    assert read.call_count == 1
    assert read.call_args.args[0]["function"]["arguments"] == '{"path": "/tmp"}'
    assert result["new_message_count"] == 3
    assert result["trajectory"]["loop_finish_reason"] == "stop"
    assert [
        response["choices"][0]["message"]["content"] for response in result["responses"]
    ] == ["p\n</parameter>\n</function>\n</tool_call>", "done"]
    assert result["trajectory"]["messages"][-1]["content"] == "done"
    first, second = [
        call.kwargs for call in chat.client.chat.completions.create.call_args_list
    ]
    assert first["messages"][-1]["partial"] is True
    assert first["tool_choice"] == "none"
    assert first["tools"] == tools
    assert "continue_final_message" not in second
    assert "tool_choice" not in second
    assert second["messages"][-1]["role"] == "tool"
    print("ChatAPI and AgentSession continuation tests passed")
