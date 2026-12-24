"""Turns the real manifest into the trial copy's: another app id and name, no autofill, no Sol, no app-to-app signer."""
import sys, xml.etree.ElementTree as ET
A = '{http://schemas.android.com/apk/res/android}'
ET.register_namespace('android', A[1:-1])
tree = ET.parse(sys.argv[1])
root = tree.getroot()
app = root.find('application')
app.set(A + 'name', '.TrialApp')
app.set(A + 'label', 'SolCrypt Trial')
queries = root.find('queries')
root.remove(queries)
for x in list(app):
    name = x.get(A + 'name')
    if x.tag in ('activity', 'service') and name in ('.RaypassAutofillService', '.AutofillAuthActivity', '.AutofillPickActivity', '.NostrActivity'):
        app.remove(x)
    elif name in ('.MainActivity', '.SettingsActivity'):
        x.set(A + 'exported', 'false')
        for f in x.findall('intent-filter'): x.remove(f)
    if x.get(A + 'label', '').startswith('@string/settings'): x.set(A + 'label', 'SolCrypt Trial settings')
start = ET.SubElement(app, 'activity', {A + 'name': '.TrialActivity', A + 'exported': 'true'})
f = ET.SubElement(start, 'intent-filter')
ET.SubElement(f, 'action', {A + 'name': 'android.intent.action.MAIN'})
ET.SubElement(f, 'category', {A + 'name': 'android.intent.category.LAUNCHER'})
assert app.find("activity[@%sname='.RemoteActivity']" % A) is not None
tree.write(sys.argv[2], encoding='utf-8', xml_declaration=True)
