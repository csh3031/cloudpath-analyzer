"""Verify Workspace focus across pending and completed calculations."""
import pytest

from test_h3_h4_workspace_input_lifecycle import run


@pytest.mark.parametrize(('callback', 'pending', 'hidden'), [
    ('focus', False, False),
    ('focus', True, False),
    ('visibilitychange', True, False),
    ('focus', True, True),
])
def test_focus_rechecks_input_when_workspace_is_available(callback, pending, hidden):
    result = run(f"""
oldResult();
server=changed;
if ({str(pending).lower()}) changeBusy(true);
callbacks.{callback}();
await pause();
const interim=observed();
if ({str(hidden).lower()}) document.visibilityState='hidden';
if ({str(pending).lower()}) changeBusy(false);
await pause();
const settled=observed();
document.visibilityState='visible';
callbacks.focus();
await pause();
console.log(JSON.stringify({{interim,settled,returned:observed()}}));
""")
    assert result['interim']['exported'] == pending
    assert result['settled']['exported'] == hidden
    assert result['returned']['identity'] == 'source-b'
    assert not result['returned']['exported']
    assert result['returned']['raw'] == ''
    assert result['returned']['reads'] == (2 if hidden else 3)
