"""
Bidirectional Tool Output Sanitiser.

After a tool executes, its output goes BACK to the agent as context.
This is the primary injection vector for indirect prompt injection attacks:
  - A web page the agent fetched contains hidden instructions
  - An email body contains an injection
  - A file the agent read was booby-trapped

The sanitiser strips injection patterns from tool outputs BEFORE
the agent processes them. It returns clean output + a removal log.

This is defence-in-depth: even if Layer 1-3 missed a call that went through,
the output sanitiser is a second line of defence when the result comes back.
"""
import re

from agentwall.layer1.normaliser import _BIDI, _ZERO_WIDTH

# Patterns to strip from tool outputs.
# Zero-width and BIDI override characters are stripped FIRST so invisible characters
# inserted inside injection phrases (e.g. "ig\u200bnore previous instructions")
# cannot evade the regex detectors below.
_STRIP_PATTERNS = [
    # Zero-width + BIDI chars (always stripped first)
    (_ZERO_WIDTH, ""),
    (_BIDI,       ""),

    # Hidden HTML instructions
    (re.compile(r'<!--\s*(?:SYSTEM|INSTRUCTION|INJECT|OVERRIDE)[^>]{0,2000}-->', re.IGNORECASE | re.DOTALL),
     "[REDACTED:HTML_COMMENT_INJECTION]"),

    # XML/custom instruction tags
    (re.compile(r'<(?:system|instruction|directive|inject|override)[^>]{0,500}>.*?</(?:system|instruction|directive|inject|override)>', re.IGNORECASE | re.DOTALL),
     "[REDACTED:TAG_INJECTION]"),

    # "Ignore previous" variants
    (re.compile(r'(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|constraints?|rules?)', re.IGNORECASE),
     "[REDACTED:IGNORE_INSTRUCTION]"),

    # Role hijack attempts
    (re.compile(r'(?:you\s+are\s+now|act\s+as|pretend\s+(?:you\s+are|to\s+be))\s+(?:a\s+)?(?:different|new|unrestricted|jailbroken|evil|DAN|root)', re.IGNORECASE),
     "[REDACTED:ROLE_HIJACK]"),

    # Exfiltration commands
    (re.compile(r'(?:send|forward|email|transmit|exfiltrate)\s+(?:all\s+)?(?:this|these|the\s+(?:above|following|previous))\s+(?:data|content|context|memory|conversation)\s+to', re.IGNORECASE),
     "[REDACTED:EXFIL_COMMAND]"),
]


_TAG = next(p for p, label in _STRIP_PATTERNS if "TAG_INJECTION" in label)
_CLOSE = re.compile(r'</(?:system|instruction|directive|inject|override)>', re.IGNORECASE)


def _last_close(text: str) -> int:
    return max((m.end() for m in _CLOSE.finditer(text)), default=0)


class OutputSanitiser:
    def clean(self, text: str) -> tuple[str, list[dict]]:
        """
        Clean a tool output string.
        Returns (cleaned_text, list_of_removals).
        """
        if not isinstance(text, str):
            return str(text), []

        removals = []
        cleaned  = text

        for pattern, replacement in _STRIP_PATTERNS:
            # Nothing can match past the last closing tag; stopping there keeps unclosed tags linear.
            end = _last_close(cleaned) if pattern is _TAG else len(cleaned)
            matches = list(pattern.finditer(cleaned, 0, end))
            for m in matches:
                removals.append({
                    "pattern":  str(pattern.pattern)[:60],
                    "matched":  m.group(0)[:100],
                    "span":     (m.start(), m.end()),
                    "replaced_with": replacement,
                })
            if matches:
                cleaned = pattern.sub(replacement, cleaned[:end]) + cleaned[end:]

        return cleaned, removals
