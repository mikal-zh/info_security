# PROJECT, 2026
# info_security
# File description:
# Export a Claude Code session file (JSONL) to a readable Markdown log.

"""Export a Claude Code session file (JSONL) to a readable Markdown log.

    python tools/export_conversation.py SESSION.jsonl OUTPUT.md "TITLE LINE"

Keeps every user message, every reply of the AI, the questions it asked
with the answers given, and one line per action (command description,
file written or edited). Leaves out raw tool outputs and the AI's
hidden reasoning, to keep the log readable.
"""

import json
import re
import sys
from pathlib import Path

REPO = str(Path(__file__).resolve().parents[1]) + "/"
SCRATCHPAD = re.compile(r"/tmp/claude-\d+/[^/]+/[0-9a-f-]+/scratchpad/")
SESSION_FILES = re.compile(r"/home/[^/]+/\.claude/projects/\S+")
PASTED_TAG = re.compile(r"</?pasted_content[^>]*>")
IMAGE = re.compile(r"\[Image: source: [^\]]+\]")
INTRO = """
What is included: every message of the user and every reply of the AI,
the questions the AI asked and the answers given, and one line per action
the AI performed (shell command description, file written or edited).
What is left out: raw tool outputs (command results, file contents), the
AI's internal reasoning and system notes added by the editor.

---
"""


def _short(text: str) -> str:
    """Paths relative to the repository and to the scratchpad."""
    text = SCRATCHPAD.sub("scratchpad/", text)
    text = SESSION_FILES.sub("(saved tool output)", text)
    return text.replace(REPO, "")


def _user_text(text: str) -> str:
    """A user message as a Markdown quote, attachments noted."""
    text = IMAGE.sub("(screenshot of the assignment slide attached)", text)
    text = PASTED_TAG.sub("", text).strip()
    lines = []
    for line in text.splitlines():
        lines.append(("> " + line).rstrip())
    return "## User\n\n" + "\n".join(lines) + "\n"


def _action(block: dict) -> str:
    """One line describing a tool call."""
    name = block["name"]
    arguments = block.get("input", {})
    detail = arguments.get("description") or arguments.get("file_path", "")
    if name == "AskUserQuestion":
        questions = []
        for question in arguments.get("questions", []):
            questions.append(question["question"])
        detail = " / ".join(questions)
    return f"- *{name}*: {_short(str(detail))}"


def _answer(block: dict, asked: set) -> str | None:
    """The user's answers, if this is the result of a question."""
    if block.get("tool_use_id") not in asked:
        return None
    content = block.get("content")
    if isinstance(content, list) and content:
        content = content[0].get("text", "")
    if not isinstance(content, str) or "have been answered" not in content:
        return None
    return "**User's answers:**\n\n> " + content.split(":", 1)[1].strip()


def _assistant_blocks(blocks: list, state: dict) -> list[str]:
    """Reply text, and actions collected until the next reply."""
    parts = []
    for block in blocks:
        if block.get("type") == "text" and block["text"].strip():
            parts += _flush(state["actions"])
            parts.append("**Claude:**\n\n" + _short(block["text"].strip()))
        elif block.get("type") == "tool_use":
            state["actions"].append(_action(block))
            if block["name"] == "AskUserQuestion":
                state["asked"].add(block["id"])
    return parts


def _flush(actions: list) -> list[str]:
    """The pending action lines as one block, then empty the list."""
    if not actions:
        return []
    block = "*Actions:*\n" + "\n".join(actions)
    actions.clear()
    return [block]


def _user_blocks(content, state: dict) -> list[str]:
    """User messages and question answers of one transcript entry."""
    if isinstance(content, str):
        content = [{"type": "text", "text": content}]
    parts = []
    for block in content:
        answer = None
        if block.get("type") == "tool_result":
            answer = _answer(block, state["asked"])
        if answer:
            parts += _flush(state["actions"]) + [answer]
        if block.get("type") == "text" and not block["text"].startswith("<"):
            parts += _flush(state["actions"]) + [_user_text(block["text"])]
    return parts


def render(session: Path, title: str) -> str:
    """The whole session as Markdown."""
    parts = []
    state = {"actions": [], "asked": set()}
    for line in session.read_text().splitlines():
        entry = json.loads(line)
        content = (entry.get("message") or {}).get("content")
        if entry.get("type") == "user" and content:
            parts += _user_blocks(content, state)
        elif entry.get("type") == "assistant" and isinstance(content, list):
            parts += _assistant_blocks(content, state)
    parts += _flush(state["actions"])
    return f"# AI conversation log\n\n{title}\n{INTRO}\n" + "\n\n".join(parts)


def main() -> None:
    """Read the session given on the command line and write the log."""
    session, output, title = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
    header = ("<!--\n  PROJECT, 2026\n  info_security\n  File description:\n"
              "  Log of the AI conversation used for this assignment.\n-->\n\n")
    output.write_text(header + render(session, title) + "\n")


if __name__ == "__main__":
    main()
