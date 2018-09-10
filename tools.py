from config import *
import time
import asyncio
import aiohttp
import aiosocks
from threading import Lock
from aiosocks.connector import ProxyConnector, ProxyClientRequest
import __main__

class SuperGlobal:
    def __getattr__(self, name):
        ret = __main__.__dict__.get(name)
        if ret == None:
            raise KeyError("No variable named {} in the global namespace".format(name))
        return ret
        
    def __setattr__(self, name, value):
        __main__.__dict__[name] = value
        
    def __delattr__(self, name):
        if name in __main__.__dict__.keys():
            del  __main__.__dict__[name]

def load_usernames(usernames):
    try:    un = open(usernames).readlines()
    except: un = usernames
    sg = SuperGlobal()
    try:
        sg._USERNAMES.extend([u.strip() for u in un])
    except:
        sg._USERNAMES = [u.strip() for u in un]
    return

def load_passwords(passwords):
    global _PASSWORDS
    try:    pw = open(passwords).readlines()
    except: pw = passwords
    sg = SuperGlobal()
    try:
        sg._PASSWORDS.extend([p.strip() for p in pw])
    except:
        sg._PASSWORDS = [p.strip() for p in pw]
    return

class Credential:
    def __init__(self,username,password):
        self.u = username
        self.p = password

class LoginDB:
    def __init__(self,users_first=False):
        sg = SuperGlobal()
        self.lock = Lock()
        try:
            self.usernames = sg._USERNAMES
        except:
            sg._USERNAMES = []
            self.usernames = sg._USERNAMES
        try:
            self.passwords = sg._PASSWORDS
        except:
            sg._PASSWORDS = []
            self.passwords = sg._PASSWORDS
        self.users_first = users_first
        self.gen = self.gen_all_combos()
        self.current_login = None

    def username(self):
        if self.current_login == None:
            next(self)
        return self.current_login.u

    def password(self):
        if self.current_login == None:
            next(self)
        return self.current_login.p

    def __next__(self):
        if not len(self.usernames) or not len(self.passwords):
            raise Exception("Either no usernames or no passwords. Use load_usernames() and load_passwords().")
        self.lock.acquire()
        try:
            self.current_login = next(self.gen)
        except StopIteration:
            self.current_login = Credential(None,None)
        self.lock.release()
        return self.current_login

    def load_logins(self,usernames,passwords):
        self.load_usernames(usernames)
        self.load_passwords(passwords)

    def gen_all_combos(self):
        if self.users_first:
            for p in self.passwords:
                for u in self.usernames:
                    yield Credential(u,p)
        else:
            for u in self.usernames:
                for p in self.passwords:
                    yield Credential(u,p)

    def random_login(self,chars=8):
        u = os.urandom((chars+1)//2).hex()[:chars]
        p = os.urandom((chars+1)//2).hex()[:chars]
        return Credential(u,p)




























