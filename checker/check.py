"""Mind checker: no secrets, no personal data, bounded profile size.
Run from repo root: python3 checker/check.py
"""
import pathlib, re, sys
ROOT = pathlib.Path(__file__).resolve().parent.parent
SECRET_PATTERNS = [
    r'(?i)(api[_-]?key|password|secret|token)\s*[:=]\s*\S{8,}',
    r'ghp_[A-Za-z0-9]{20,}', r'sk-[A-Za-z0-9]{20,}',
    r'-----BEGIN [A-Z ]*PRIVATE KEY-----',
    r'\b\d{1,3}(?:\.\d{1,3}){3}\b',  # no raw IP addresses in the mind
]
PERSONAL_TERMS = []  # owner-specific terms stay in the private local checker
fails = []
profile = ROOT / 'fixtures' / 'profile'
total = 0
for f in sorted(profile.glob('*.md')):
    text = f.read_text(encoding='utf-8')
    total += len(text)
    for pat in SECRET_PATTERNS:
        if re.search(pat, text):
            fails.append(f'{f.name}: secret-like pattern {pat}')
    for term in PERSONAL_TERMS:
        if term in text.lower():
            fails.append(f'{f.name}: personal term {term}')
    print(f.name, len(text))
print('profile total chars', total)
if total > 9000:
    fails.append(f'profile too large: {total} > 9000 (prefill cost)')
for name in ['SOUL.md', 'MEMORY.md', 'AGENTS.md', 'SKILL.md', 'TASK.md', 'CURRICULUM.md']:
    if not (profile / name).exists():
        fails.append(f'missing profile/{name}')
print('FAILURES', fails)
sys.exit(1 if fails else 0)
