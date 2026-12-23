"""GTK Load unpacked on the disposable Xvfb desktop."""
import subprocess

def pick(manager, parent='extension'):
    manager.locator('extensions-toolbar #loadUnpacked').click(no_wait_after=True)
    manager.wait_for_timeout(1600)
    def dialog():
        title = subprocess.check_output(['xdotool','getactivewindow','getwindowname']).decode().strip()
        print('Active window',title[:80],flush=True)
        return title
    dialog()
    def key(*keys):
        subprocess.run(['xdotool','key',*keys],check=True)
        manager.wait_for_timeout(500)
    # Start on Home, not Recent, and explicitly show hidden directories.
    key('alt+Home')
    key('ctrl+h')
    buttons={}
    def choose(label,clicks=1):
        active=subprocess.check_output(['xdotool','getactivewindow']).decode().strip()
        image=subprocess.check_output(['import','-window',active,'png:-'])
        words=subprocess.check_output(['tesseract','stdin','stdout','--psm','6','tsv'],input=image).decode().splitlines()
        labels=[line.split('\t') for line in words if len(line.split('\t'))==12 and line.split('\t')[11].strip()]
        # Record the location of Open before the selection highlight hides it.
        for r in labels:
            for name in ('extension','legacy','current','open'):
                if name in r[11].lower():
                    buttons[name]=tuple(map(int,r[6:10]))
        if label not in buttons:
            return False
        x,y,w,h=buttons[label]
        print('Select',label,x,y,flush=True)
        subprocess.run(['xdotool','mousemove','--window',active,str(x+w//2),str(y+h//2),'click','--repeat',str(clicks),'1'],check=True)
        manager.wait_for_timeout(800)
        return True
    if not choose(parent,2):
        key('ctrl+h')
        if not choose(parent,2):
            raise RuntimeError('Managed folder missing')
    assert choose('current')
    assert choose('open')
    if 'Select the extension directory' in dialog():
        key('alt+o')
    manager.wait_for_timeout(1100)
    if not manager.locator('extensions-item').count():
        print('Picker state',manager.locator('extensions-load-error').all_inner_texts(),flush=True)
        dialog()
    print('Load unpacked',manager.locator('extensions-item').all_inner_texts(),flush=True)
