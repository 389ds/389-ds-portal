import os
import base64
import copy

from cryptography.fernet import Fernet
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from flask import Flask, session, redirect, url_for, escape, request, render_template

from lib389 import DirSrv
from lib389.idm.account import Accounts
from lib389.idm.user import nsUserAccounts

app = Flask(__name__)

# Set the secret key to some random bytes. Keep this really secret!
app.secret_key = os.urandom(16)

# url_for('static', filename='css/bootstrap.min.css')
# url_for('static', filename='js/bootstrap.min.js')
# url_for('static', filename='js/jquery-3.3.1.slim.min.js')
# url_for('static', filename='js/popper.min.js')

CONFIG = {
    'ldapurl': 'ldapi://%2fdata%2frun%2fslapd-localhost.socket',
    'basedn': 'ou=People,dc=example,dc=com',
    # Find a way to load this from env better so it can be shared correctly.
    'cookie_key': os.urandom(64),
}


KDF = PBKDF2HMAC(
    algorithm=hashes.SHA256(),
    length=32,
    salt=b'',
    iterations=100000,
    backend=default_backend()
)
COOKIE_KEY = base64.urlsafe_b64encode(KDF.derive(CONFIG['cookie_key']))
FERNET = Fernet(COOKIE_KEY)

DISPLAY_ATTRS = [
    {
        "a": "uid",
        "multi": "true",
        "edit": "false",
    },
    {
        "a": "uidNumber",
        "multi": "false",
        "edit": "false",
    },
    {
        "a": "gidNumber",
        "multi": "false",
        "edit": "false",
    },
    {
        "a": "homeDirectory",
        "multi": "false",
        "edit": "false",
    },
    {
        "a": "mail",
        "multi": "true",
        "edit": "false",
    },
    {
        "a": "displayName",
        "multi": "false",
        "edit": "true",
    },
    {
        "a": "legalName",
        "multi": "false",
        "edit": "true",
    },
    {
        "a": "loginShell",
        "multi": "false",
        "edit": "false",
    },
    {
        "a": "nsSshPublicKey",
        "multi": "true",
        "edit": "true",
    },
]

GET_DISPLAY_ATTRS = [ x["a"] for x in DISPLAY_ATTRS ]

def _get_ds_instance(ldapurl, binddn, password):
    inst = DirSrv(verbose=True)
    inst.remote_simple_allocate(ldapurl, binddn, password)
    return inst

def _get_name_to_dn(ldapurl, name, basedn, binddn=None, password=None):
    inst = _get_ds_instance(ldapurl, binddn, password)
    inst.open()
    # Use the idm account module.
    accounts = Accounts(inst, basedn)
    # Use the filter type
    cands = accounts.filter(f'(|(cn={name})(uid={name}))')
    # Check there is only one?
    if len(cands) == 0:
        raise
    elif len(cands) > 1:
        raise
    # Now get the dn.
    return cands[0].dn

def _bind_dn(ldapurl, binddn, password):
    inst = _get_ds_instance(ldapurl, binddn, password)
    inst.open()
    inst.unbind_s()
    return True

@app.route('/', methods=['GET', 'POST'])
def index():
    # How to handle no auth?
    if 'dn' not in session:
        return redirect(url_for('login'))
    print("Got: %s" % request.json)

    # Check and handle no dn/password still ...
    dn = session['dn']
    enc_token = session['token']
    app.logger.debug(f'{enc_token}')
    # Decrypt and turn to utf8
    # TODO: Handle decrypt failure.
    token = FERNET.decrypt(enc_token).decode()
    app.logger.debug(f'{dn}, {token}')

    inst = _get_ds_instance(CONFIG['ldapurl'], dn, token)
    try:
        inst.open()
    except e:
        print("ruh roh")
        print(e)
    finally:
        # TODO
        pass

    try:
        nsaccts = nsUserAccounts(inst, CONFIG['basedn'], rdn=None)
        acct = nsaccts.get(dn=dn)

        avas = acct.get_attrs_vals_utf8(GET_DISPLAY_ATTRS)
        deets = copy.deepcopy(DISPLAY_ATTRS)
        for x in deets:
            vs = avas[x["a"]]
            x.update({"v": vs})
        print(deets)

    finally:
        # Need to check the state befine unbind, else we get an exception
        # if open failed.
        inst.unbind_s()

    return render_template('hello.html', dn=dn, details=deets)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        app.logger.debug(request)
        # Handle no username/password
        name = request.form['username']
        pw = request.form['password']
        app.logger.debug(f'{name}, {pw}')

        dn = _get_name_to_dn(CONFIG['ldapurl'], name, CONFIG['basedn'])
        app.logger.debug(f'authenticating as {dn}')

        if _bind_dn(CONFIG['ldapurl'], dn, pw):
            session['dn'] = dn
            # Enc the pw
            token = FERNET.encrypt(str.encode(pw))
            session['token'] = token
            return redirect(url_for('index'))
    return render_template('login.html')

@app.route('/logout')
def logout():
    # remove the username from the session if it's there
    session.pop('dn', None)
    session.pop('token', None)
    return redirect(url_for('index'))

