#!/usr/bin/env python3
"""Generate public Gadget wire fixtures with the pinned official SDK encoders.

Run from the project root. No network, credentials, shell commands, or third-party
Python packages are used. The SDK remains under the ignored reference directory;
only these public bytes are committed. The source hashes prevent an unnoticed
reference update from changing this independent fixture generator.
"""

import ast
import base64
import hashlib
import json
import logging
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
PROJECT = Path(__file__).resolve().parent.parent
SDK_SOURCE = PROJECT / ".cache/reference/sdk/linux/src"
SDK_PACKAGE = SDK_SOURCE / "musegadget"
SDK_COMMIT = "6a1630e38ee1444b648beea70b02a2ef10bc9ac1"
SOURCE_HASHES = {
    "noise/_proto.py": "195e5ce6b310e455db41180c9470d42fc942ce7ad47c9871e2885cadc3f9dedd",
    "noise/envelope.py": "56a667c5b38e5597383c7d9488893dc17026f960790a9dec1f6c448b0ce56a65",
    "noise/framing.py": "cf4d7e3f8478f917612aaecec80b207a56ba16bc98b4ed39549d56cdc1d3e986",
    "link_client.py": "5e0d56ca83226271900a2965794c59666197a3ea4fb0d3bda3473e9ad6022a3b",
}


def b64(value):
    return base64.b64encode(value).decode("ascii")


def main():
    for relative, expected in SOURCE_HASHES.items():
        actual = hashlib.sha256((SDK_PACKAGE / relative).read_bytes()).hexdigest()
        if actual != expected:
            raise SystemExit(f"Pinned SDK source hash mismatch: {relative}")
    sys.path.insert(0, str(SDK_SOURCE))
    from musegadget.noise.envelope import (
        ApplicationRequest,
        ApplicationResponse,
        BodyChunk,
        Header,
        Reset,
        ResetCode,
        ServiceFrame,
        ServiceRequest,
        ServiceResponse,
        ServiceType,
        encode_service_frame,
        encode_service_request,
        encode_service_response,
    )
    from musegadget.noise.framing import (
        MAX_CHUNK_PAYLOAD,
        NoiseFrameDecoder,
        encode_noise_frames,
    )

    # Compile only the actual SDK's control codec definitions. Importing its
    # complete client would also require unrelated TLS/voice/crypto packages.
    source = ast.parse((SDK_PACKAGE / "link_client.py").read_text())
    codec_ast = ast.Module(
        body=[
            node
            for node in source.body
            if isinstance(node, (ast.FunctionDef, ast.ClassDef))
            and node.name in {"encode_message", "MessageDecoder"}
        ],
        type_ignores=[],
    )
    codec = {
        "json": json,
        "struct": struct,
        "MAX_INBOUND_MESSAGE": 4 * 1024 * 1024,
        "log": logging.getLogger("gadget-vector-generator"),
    }
    exec(compile(codec_ast, "pinned-SDK-link-client-codec", "exec"), codec)
    encode_message = codec["encode_message"]

    def outgoing(frame):
        return encode_service_request(
            ServiceRequest(ServiceType.SERVICE_GADGET, encode_service_frame(frame))
        )

    def incoming(frame):
        return encode_service_response(ServiceResponse(encode_service_frame(frame)))

    objects = [
        {"id": "fixed-register", "ok": True},
        {
            "method": "link.invoke",
            "id": "fixed-invoke",
            "command": "device.health",
            "params": {},
            "timeout_ms": 1000,
        },
        {"event": "node.unpaired"},
    ]
    messages = [
        {
            "name": name,
            "json": json.dumps(obj, separators=(",", ":")),
            "wire": b64(encode_message(obj)),
        }
        for name, obj in zip(("register-reply", "invoke", "unpaired"), objects)
    ]
    control_stream = b"".join(encode_message(obj) for obj in objects)
    keepalive_stream = (
        struct.pack("<I", 0)
        + encode_message(objects[0])
        + struct.pack("<I", 0)
        + encode_message(objects[1])
        + struct.pack("<I", 0)
        + encode_message(objects[2])
    )
    decoder = codec["MessageDecoder"]()
    assert decoder.feed(keepalive_stream) == objects

    bodies = []
    for name, data in (("control-message", encode_message(objects[1])), ("empty", b"")):
        bodies.append(
            {
                "name": name,
                "data": b64(data),
                "wire": b64(outgoing(ServiceFrame.body_chunk(1, BodyChunk(data)))),
            }
        )

    responses = []
    response_cases = (
        (
            "headers-and-body",
            ServiceFrame.response(
                1,
                ApplicationResponse(
                    200,
                    [Header("content-type", "application/octet-stream")],
                    encode_message(objects[0]),
                    False,
                ),
            ),
            3,
            200,
            encode_message(objects[0]),
            False,
        ),
        (
            "no-response-body",
            ServiceFrame.response(1, ApplicationResponse(204)),
            3,
            204,
            b"",
            False,
        ),
        (
            "stream-body",
            ServiceFrame.body_chunk(1, BodyChunk(control_stream)),
            4,
            0,
            control_stream,
            False,
        ),
        (
            "stream-ended",
            ServiceFrame.body_chunk(9, BodyChunk(b"done", True)),
            4,
            0,
            b"done",
            True,
        ),
        (
            "stream-reset",
            ServiceFrame.reset(1, Reset(ResetCode.CANCELLED, "fixed-test-reset")),
            5,
            0,
            b"",
            False,
        ),
    )
    for name, frame, kind, status, body, end in response_cases:
        responses.append(
            {
                "name": name,
                "wire": b64(incoming(frame)),
                "stream": frame.stream_id,
                "kind": kind,
                "status": status,
                "body": b64(body),
                "end": end,
            }
        )

    framing = []
    for name, chunk_id, size in (
        ("empty-negative-id", -1, 0),
        ("single-positive-id", 0x0102030405060708, 37),
        ("multiple-negative-id", -(1 << 63), 2 * MAX_CHUNK_PAYLOAD + 17),
    ):
        data = bytes(index % 251 for index in range(size))
        frames = encode_noise_frames(data, chunk_id=chunk_id)
        official_decoder = NoiseFrameDecoder()
        output = None
        for frame in reversed(frames):
            output = official_decoder.decode(frame)
        assert output == data
        framing.append(
            {
                "name": name,
                "chunk_id": chunk_id,
                "size": size,
                "pattern_modulus": 251,
                "sha256": hashlib.sha256(data).hexdigest(),
                "frames": [b64(frame) for frame in frames],
            }
        )

    result = {
        "description": "Public fixed test data generated by the official pinned SDK; no credentials or network.",
        "sdk_commit": SDK_COMMIT,
        "source_sha256": SOURCE_HASHES,
        "request": b64(
            outgoing(
                ServiceFrame.request(1, ApplicationRequest("POST", "/api/gadget/control"))
            )
        ),
        "bodies": bodies,
        "responses": responses,
        "messages": messages,
        "keepalive_stream": b64(keepalive_stream),
        "framing": framing,
    }
    destination = PROJECT / "testdata/gadget-wire.json"
    destination.write_text(json.dumps(result, indent=2) + "\n")
    print(f"Generated public fixed SDK vectors: {destination.relative_to(PROJECT)}")


if __name__ == "__main__":
    main()
