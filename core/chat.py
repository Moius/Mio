"""Standalone reader. No application imports, host commands, or caller-selected destination."""
import http.client
import json
import os
from pathlib import Path
import re
import stat
import time

def require(ok):
    if not ok:
        raise ValueError('invalid input')


def identity(data):
    require(type(data) is dict and data.keys()=={'token','user_id','chat_id'})
    uid, chat = data['user_id'],data['chat_id']
    require(type(uid) is int and type(chat) is int and 0<uid==chat<2**52)
    require(type(data['token']) is str and re.fullmatch(r'[1-9][0-9]{0,18}:[a-zA-Z0-9_-]{20,128}',data['token']))
    return data


def file_json(path, *, public=False):
    require(path.is_absolute() and path.resolve()==path)
    if public:
        d=path.parent.stat()
        require(os.geteuid()!=0 and os.getegid()!=0 and d.st_uid==0
                and d.st_gid==os.getegid() and stat.S_IMODE(d.st_mode)==0o750)
    fd = os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_nlink==1)
        if public:
            require(s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o640 and s.st_gid==os.getegid())
        else:
            require(s.st_uid in (0,os.geteuid()) and stat.S_IMODE(s.st_mode) in (0o400,0o600))
        limit = 262144 if public else 4096
        raw = f.read(limit+1)
        require(len(raw)<=limit)
        return json.loads(raw)


class Telegram:
    def __init__(self, data, view):
        self.view = view
        data = identity(data)
        self.token,self.user,self.chat = data['token'],data['user_id'],data['chat_id']

    def _post(self,method,body):
        require(method in ('sendMessage','getUpdates'))
        conn = http.client.HTTPSConnection('api.telegram.org',timeout=40 if method=='getUpdates' else 12)
        try:
            conn.request('POST','/bot'+self.token+'/'+method,json.dumps(body).encode(),
                         {'Content-Type':'application/json'})
            response = conn.getresponse()
            raw = response.read(1048577)
            require(response.status==200 and len(raw)<=1048576)
            result = json.loads(raw)
            require(result.get('ok') is True)
            return result['result']
        finally:
            conn.close()

    def send(self,text):
        text = clip(text)
        result = self._post('sendMessage',dict(chat_id=self.chat,text=text,entities=self.view.entities(text),protect_content=True,
                                              link_preview_options={'is_disabled':True}))
        require(result['chat']['id']==self.chat and result['chat']['type']=='private')

    def updates(self,offset):
        items = self._post('getUpdates',dict(offset=offset,timeout=25,limit=20,allowed_updates=['message']))
        require(type(items) is list)
        return items


def command(update, api, now):
    if type(update) is not dict or update.keys() != {'update_id','message'}:
        return
    m = update['message']
    if type(m) is not dict or any(key.startswith(('forward_', 'edit_', 'sender_', 'via_', 'business_'))
                                  or key in ('is_automatic_forward','external_reply','guest_bot_caller_user',
                                             'reply_to_message','quote','is_from_offline') for key in m):
        return
    sender,chat = m.get('from'),m.get('chat')
    if type(sender) is not dict or type(chat) is not dict:
        return
    if not (sender.get('is_bot') is False and chat.get('type')=='private'
            and type(sender.get('id')) is int and sender['id']==api.user
            and type(chat.get('id')) is int and chat['id']==api.chat
            and type(m.get('date')) is int and -10<=now-m['date']<=120):
        return
    if type(m.get('text')) is str and m['text'] in api.view.COMMANDS:
        return m['text']



def clip(text,limit=4000):
    # Cutting between surrogate halves drops just the incomplete code point.
    return text.encode('utf-16-le')[:2*limit].decode('utf-16-le','ignore')


def entities(text,style):
    result=[]
    offset=0
    for i,line in enumerate(text.split('\n')):
        size=len(line.encode('utf-16-le'))//2
        kind=style(i,line)
        if kind and size:
            require(kind in ('bold','italic','code','pre','underline','strikethrough'))
            result.append(dict(type=kind,offset=offset,length=size))
        offset+=size+1
    return result
def poll(api, offset, load, clock=time.time):
    for update in api.updates(offset):
        if type(update) is not dict or type(update.get('update_id')) is not int:
            continue
        uid = update['update_id']
        if uid<offset:
            continue
        offset = uid+1
        cmd = command(update,api,clock())
        if not cmd:
            continue
        try:
            doc=load()
            start,end=doc['generated'],doc['expires']
            require(type(start) is int and type(end) is int and start<=clock()<end<=start+3600)
            text=api.view.render(cmd,doc,clock())
        except Exception:
            text = api.view.UNAVAILABLE
        try:
            api.send(text)
        except Exception:
            # Drop a failed interactive reply. Never replay a batch of personal queries.
            pass
    return offset


def serve(view,path,credential):
    require(os.geteuid()!=0 and os.getegid()!=0)
    require(re.fullmatch(r'[a-zA-Z0-9_-]+[.a-zA-Z0-9_-]*',credential))
    require(view.COMMANDS and all(re.fullmatch(r'/[a-z0-9_]{1,32}',c) for c in view.COMMANDS))
    api=Telegram(file_json(Path(os.environ['CREDENTIALS_DIRECTORY'])/credential),view)
    offset = 0
    last = time.monotonic()
    delay = 2
    while True:
        try:
            # Telegram may choose a new random ID after a week without updates.
            if time.monotonic()-last>6*86400:
                offset = 0
            next_id = poll(api,offset,lambda:file_json(path,public=True))
            if next_id!=offset:
                last = time.monotonic()
            offset,delay = next_id,2
        except Exception:
            time.sleep(delay)
            delay = min(delay*2,60)
