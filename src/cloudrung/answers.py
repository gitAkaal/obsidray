"""The questionnaire answers file: read it, and write one to fill in."""

from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Any

from pydantic import BeforeValidator

from cloudrung.models import Answer, AnsweredQuestion, Strict
from cloudrung.resources import InputError, load_questions, read_user_yaml

HEADER = "# Answer each question with yes, partial, no, na or unanswered."
YAML_BOOLEANS = {True: Answer.YES, False: Answer.NO}


def _from_yaml(value: Any) -> Any:
    """YAML reads a bare yes or no as true or false."""
    return YAML_BOOLEANS[value] if isinstance(value, bool) else value


class AnswersFile(Strict):
    answers: dict[str, Annotated[Answer, BeforeValidator(_from_yaml)]]


def load_answers(path: Path | None = None) -> tuple[AnsweredQuestion, ...]:
    """Every question with its answer; the ones the file leaves out are unanswered."""
    questions = load_questions()
    given = read_user_yaml(path, AnswersFile).answers if path else {}
    unknown = sorted(set(given) - {question.id for question in questions})
    if unknown:
        raise InputError(f"Unknown question in the answers file: {', '.join(unknown)}")
    return tuple(
        AnsweredQuestion(question=question, answer=given.get(question.id, Answer.UNANSWERED))
        for question in questions
    )


def render_answers(answers: Mapping[str, Answer]) -> str:
    """The text of an answers file, with each question as a comment above its answer."""
    lines = [HEADER, "answers:"]
    for question in load_questions():
        answer = answers.get(question.id, Answer.UNANSWERED)
        lines += [f"  # {question.text}", f"  {question.id}: {answer.value}"]
    return "\n".join(lines) + "\n"
