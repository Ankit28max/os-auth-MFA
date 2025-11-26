from flask import Flask, request, jsonify
from models import User, AuditLog, initialize_db
import pyotp
import datetime

app = Flask(__name__)

@app.before_request
def before_request():
    initialize_db()

# Simple in-memory rate limiter: {ip: [timestamp, ...]}
RATE_LIMIT_WINDOW = 60 # seconds
RATE_LIMIT_MAX_REQUESTS = 5
request_history = {}

def check_rate_limit():
    ip = request.remote_addr
    now = datetime.datetime.now().timestamp()
    
    if ip not in request_history:
        request_history[ip] = []
    
    # Clean old requests
    request_history[ip] = [t for t in request_history[ip] if now - t < RATE_LIMIT_WINDOW]
    
    if len(request_history[ip]) >= RATE_LIMIT_MAX_REQUESTS:
        return True
    
    request_history[ip].append(now)
    return False

@app.route('/verify-mfa', methods=['POST'])
def verify_mfa():
    if check_rate_limit():
        return jsonify({'status': 'fail', 'message': 'Rate limit exceeded'}), 429

    data = request.json
    username = data.get('username')
    token = data.get('token')

    if not username or not token:
        return jsonify({'status': 'error', 'message': 'Missing username or token'}), 400

    try:
        user = User.get(User.username == username)
        if not user.is_mfa_enabled:
             # If MFA not enabled, fail secure or allow? 
             # For this secure module, we expect MFA to be enforced if enrolled.
             # If not enrolled, maybe allow? Let's assume strict mode: must be enrolled.
             return jsonify({'status': 'fail', 'message': 'MFA not enrolled'}), 403
        
        totp = pyotp.TOTP(user.totp_secret)
        if totp.verify(token):
            AuditLog.create(user=user, event_type='MFA_SUCCESS', ip_address=request.remote_addr)
            return jsonify({'status': 'success'})
        else:
            AuditLog.create(user=user, event_type='MFA_FAIL', ip_address=request.remote_addr)
            return jsonify({'status': 'fail', 'message': 'Invalid token'}), 401

    except User.DoesNotExist:
        return jsonify({'status': 'fail', 'message': 'User not found'}), 404
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/log', methods=['POST'])
def log_event():
    data = request.json
    username = data.get('username')
    event = data.get('event')
    
    if username and event:
        try:
            user = User.get(User.username == username)
            AuditLog.create(user=user, event_type=event, ip_address=request.remote_addr)
            return jsonify({'status': 'success'})
        except User.DoesNotExist:
            pass # Log for unknown user?
    
    return jsonify({'status': 'success'}) # Always return success to not block PAM

if __name__ == '__main__':
    app.run(port=5000)
