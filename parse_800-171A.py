"""
Parse NIST SP 800-171A text (from pdftotext -layout) into a JSON file.

Handles both:
  - Multi-objective controls: "Determine if:" followed by [a], [b], ...
  - Single-objective controls: "Determine if <text>." — treated as [a]

Usage:
    python parse_800-171A.py /tmp/nist/800-171A.txt data/objectives.json
"""
import json
import re
import sys
from pathlib import Path


# "3.1.1[a]    authorized users are identified."
OBJ_RE = re.compile(r'^\s*(\d+\.\d+\.\d+)\[([a-z])\]\s*(.*)$')

# "3.7.1             SECURITY REQUIREMENT"
CONTROL_HEADER_RE = re.compile(r'^\s*(\d+\.\d+\.\d+)\s+SECURITY REQUIREMENT\s*$')

# "ASSESSMENT OBJECTIVE" / "ASSESSMENT OBJECTIVES"
ASSESSMENT_OBJ_RE = re.compile(r'^\s*ASSESSMENT OBJECTIVES?\s*$')

# "Determine if:" or "Determine if <text>"
DETERMINE_IF_RE = re.compile(r'^\s*Determine if\s*(.*)$')

# "POTENTIAL ASSESSMENT METHODS AND OBJECTS"
METHODS_RE = re.compile(r'^\s*POTENTIAL ASSESSMENT METHODS')

# Page noise and headers we ignore
NOISE_RE = re.compile(
    r'(NIST SP 800-171A'
    r'|ASSESSING SECURITY REQUIREMENTS'
    r'|This publication is available free of charge'
    r'|^\s*PAGE\s+'
    r'|^\s*_{5,}'
    r'|^\s*CHAPTER\s+'
    r'|^\s*APPENDIX\s+'
    r'|^\s*$'
    r')'
)


def parse(text):
    lines = text.splitlines()
    objectives = {}
    current_control = None
    current_obj = None
    current_parts = []
    pending_determine_if = False

    def flush():
        nonlocal current_obj, current_parts
        if current_obj and current_control:
            raw = ' '.join(current_parts)
            clean = re.sub(r'\s+', ' ', raw).strip()
            if clean:
                objectives.setdefault(current_control, []).append({
                    'id': current_obj,
                    'text': clean,
                })
        current_obj = None
        current_parts = []

    for line in lines:
        # Skip noise first
        if NOISE_RE.search(line):
            continue

        # Control header
        hm = CONTROL_HEADER_RE.match(line)
        if hm:
            flush()
            current_control = hm.group(1)
            pending_determine_if = False
            continue

        # "ASSESSMENT OBJECTIVE" — enter the objective block
        if ASSESSMENT_OBJ_RE.match(line):
            flush()
            pending_determine_if = True
            continue

        # Explicit lettered objective
        om = OBJ_RE.match(line)
        if om:
            flush()
            control_id, letter, first_text = om.groups()
            current_control = control_id
            current_obj = f'{control_id}[{letter}]'
            current_parts = [first_text.strip()] if first_text.strip() else []
            pending_determine_if = False
            continue

        # Handle the line(s) right after ASSESSMENT OBJECTIVE
        if pending_determine_if:
            dm = DETERMINE_IF_RE.match(line)
            if dm:
                rest = dm.group(1).strip()
                if rest in ('', ':'):
                    # Multi-objective — wait for lettered lines
                    pending_determine_if = False
                    continue
                else:
                    # Single-objective — create implicit [a]
                    rest = rest.rstrip(':').strip()
                    current_obj = f'{current_control}[a]'
                    current_parts = [rest]
                    pending_determine_if = False
                    continue
            else:
                # Unexpected line — abort the pending flag
                pending_determine_if = False

        # "POTENTIAL ASSESSMENT METHODS AND OBJECTS" ends the objectives block
        if METHODS_RE.match(line):
            flush()
            continue

        # Continuation of the current objective
        if current_obj:
            current_parts.append(line.strip())

    flush()
    return objectives


def main():
    if len(sys.argv) != 3:
        print('Usage: python parse_800-171A.py <input.txt> <output.json>')
        sys.exit(1)

    src = Path(sys.argv[1])
    dst = Path(sys.argv[2])

    text = src.read_text(encoding='utf-8', errors='replace')
    objectives = parse(text)

    total = sum(len(v) for v in objectives.values())
    print(f'Controls with objectives: {len(objectives)}')
    print(f'Total objectives: {total}')

    # Show 3.5.4, 3.7.1, 3.13.11 (previously missing)
    for cid in ['3.5.4', '3.7.1', '3.13.11', '3.7.2', '3.5.3']:
        if cid in objectives:
            print(f'--- {cid} ---')
            for o in objectives[cid]:
                print(f'  {o["id"]}: {o["text"][:90]}')

    payload = {
        'source': 'NIST SP 800-171A Rev 2 (June 2018) — parsed from official PDF',
        'controls': objectives,
    }
    dst.write_text(json.dumps(payload, indent=2, sort_keys=True))
    print(f'Wrote {dst}')


if __name__ == '__main__':
    main()
