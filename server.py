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
# app.secret_key = b'\xb5\x97\x93~!t\x97\r\x1e\xfd\xea\xf8\xe9\xd5\x91\xb0'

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

@app.errorhandler(404)
@app.route('/notfound')
def notfound(arg):
    return render_template('notfound.html')

@app.route('/error')
def error():
    return render_template('error.html'), 500

@app.route('/account/<req_dn>', methods=['PATCH'])
def account_dn_update(req_dn):
    # I don't think this is correct for a post, because we can't redirect
    # the main page. We may need to return a status code the ajax can interpret
    try:
        dn = session['dn']
        enc_token = session['token']
        app.logger.debug(f'{enc_token}')
        token = FERNET.decrypt(enc_token).decode()
    except Exception as e:
        app.logger.debug(e)
        app.logger.error('Failed to decrypt auth token or get account details.')
        # TODO: Put a session invalid message here.
        return redirect(url_for('login'))

    print("Got: %s" % request.json)

    # Transform the request to the state dict expected by lib389
    state = {}
    for v in request.json:
        # This is a dict of { name, value }
        # First strip the [] from name.
        attr_name = v["name"].replace('[]', '')
        # Now get the value
        value = v["value"]
        # Create at least an empty list, needed for purging.
        l = state.setdefault(attr_name, [])
        if value != '':
            l.append(value)
    app.logger.debug(state)

    # Setup the ldap connection (if possible)
    inst = _get_ds_instance(CONFIG['ldapurl'], dn, token)
    try:
        inst.open()
    except Exception as e:
        app.logger.debug(e)
        return '', 500
    finally:
        pass

    try:
        nsaccts = nsUserAccounts(inst, CONFIG['basedn'], rdn=None)
        acct = nsaccts.get(dn=req_dn)
        acct.ensure_attr_state(state)
    except Exception as e:
        app.logger.debug(e)
        return '', 500
    finally:
        inst.unbind_s()

    return '', 200

@app.route('/account/<req_dn>/_password', methods=['PUT'])
def account_dn_password_update(req_dn):
    try:
        dn = session['dn']
        enc_token = session['token']
        app.logger.debug(f'{enc_token}')
        token = FERNET.decrypt(enc_token).decode()
    except Exception as e:
        app.logger.debug(e)
        app.logger.error('Failed to decrypt auth token or get account details.')
        # TODO: Put a session invalid message here.
        return redirect(url_for('login'))

    # Extract the content
    cur_pw = None
    new_pw = None
    conf_new_pw = None
    for val in request.json:
        if val["name"] == "currentpassword":
            cur_pw = val["value"]
        elif val["name"] == "newpassword":
            new_pw = val["value"]
        elif val["name"] == "confirmnewpassword":
            conf_new_pw = val["value"]
        else:
            pass

    # Check the content for basic sanity.
    if cur_pw is None or new_pw is None or conf_new_pw is None:
        return '', 500

    if new_pw != conf_new_pw:
        return '', 500

    # Seems okay, lets do it.
    inst = _get_ds_instance(CONFIG['ldapurl'], dn, token)
    try:
        inst.open()
    except Exception as e:
        app.logger.debug(e)
        return '', 500
    finally:
        pass

    try:
        nsaccts = nsUserAccounts(inst, CONFIG['basedn'], rdn=None)
        acct = nsaccts.get(dn=req_dn)
        acct.change_password(cur_pw, new_pw)

        # WARNING: Because we current have the pw in the token, we need to re-issue it here else
        # we'd log the user out. In the futur version when fernet comes from 389-ds, this won't
        # be needed!
        token = FERNET.encrypt(str.encode(new_pw))
        session['token'] = token

    except Exception as e:
        app.logger.debug(e)
        return '', 500
    finally:
        inst.unbind_s()

    return '', 200

@app.route('/_password', methods=['GET'])
def index_password():
    try:
        dn = session['dn']
        enc_token = session['token']
        app.logger.debug(f'{enc_token}')
        token = FERNET.decrypt(enc_token).decode()
    except Exception as e:
        app.logger.debug(e)
        app.logger.error('Failed to decrypt auth token or get account details.')
        # TODO: Put a session invalid message here.
        return redirect(url_for('login'))

    app.logger.debug(f'{dn}, {token}')
    return render_template('password.html', dn=dn)

@app.route('/', methods=['GET'])
def index():
    # Are they authenticated?
    try:
        dn = session['dn']
        enc_token = session['token']
        app.logger.debug(f'{enc_token}')
        token = FERNET.decrypt(enc_token).decode()
    except Exception as e:
        app.logger.debug(e)
        app.logger.error('Failed to decrypt auth token or get account details.')
        # TODO: Put a session invalid message here.
        return redirect(url_for('login'))


    app.logger.debug(f'{dn}, {token}')

    inst = _get_ds_instance(CONFIG['ldapurl'], dn, token)
    try:
        inst.open()
    except Exception as e:
        app.logger.debug(e)
        return redirect(url_for('error'))

    try:
        nsaccts = nsUserAccounts(inst, CONFIG['basedn'], rdn=None)
        acct = nsaccts.get(dn=dn)

        avas = acct.get_attrs_vals_utf8(GET_DISPLAY_ATTRS)
        deets = copy.deepcopy(DISPLAY_ATTRS)
        for x in deets:
            vs = avas[x["a"]]
            x.update({"v": vs})
    except Exception as e:
        app.logger.debug(e)
        return redirect(url_for('error'))

    finally:
        # At this point we must have bound because if we don't an exception
        # will be thrown in the first try/except block.
        inst.unbind_s()

    return render_template('portal.html', dn=dn, details=deets)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        try:
            app.logger.debug(request)
            # Handle no username/password
            name = request.form['username']
            pw = request.form['password']
            app.logger.debug(f'{name}, {pw}')

            dn = _get_name_to_dn(CONFIG['ldapurl'], name, CONFIG['basedn'])
            app.logger.debug(f'authenticating as {dn}')

            # TODO: Handle incorrect password differently.
            if _bind_dn(CONFIG['ldapurl'], dn, pw):
                session['dn'] = dn
                # Enc the pw
                token = FERNET.encrypt(str.encode(pw))
                session['token'] = token
                return redirect(url_for('index'))
        except Exception as e:
            app.logger.debug(e)
            return redirect(url_for('error'))
    return render_template('login.html')

@app.route('/logout')
def logout():
    # remove the username from the session if it's there
    session.pop('dn', None)
    session.pop('token', None)
    return redirect(url_for('index'))


