from flask import Flask, request, jsonify
import time
import threading
from functools import wraps
from collections import defaultdict
from datetime import datetime, timedelta

app = Flask(__name__)

# rate limiting
request_history = defaultdict(list)
rate_limit_lock = threading.Lock()  # Thread-safe rate limiting
RATE_LIMIT = 10  # requests
RATE_WINDOW = 60  # seconds

# Mock authentication tokens
VALID_TOKENS = {
    "test_token_123": "user_1",
    "admin_token_456": "admin_1"
}

# Rate limiting decorator
def rate_limit_check(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        client_ip = request.remote_addr
        current_time = datetime.now()
        
        # Clean old requests
        request_history[client_ip] = [
            req_time for req_time in request_history[client_ip]
            if current_time - req_time < timedelta(seconds=RATE_WINDOW)
        ]
        
        # Check rate limit
        if len(request_history[client_ip]) >= RATE_LIMIT:
            return jsonify({
                "error": "Rate limit exceeded",
                "message": f"Maximum {RATE_LIMIT} requests per {RATE_WINDOW} seconds"
            }), 429
        
        # Add current request
        request_history[client_ip].append(current_time)
        return f(*args, **kwargs)
    return decorated_function

# Authentication decorator
def require_auth(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        auth_header = request.headers.get('Authorization')
        
        if not auth_header:
            return jsonify({"error": "No authentication token provided"}), 401
        
        # Extract token (expecting "Bearer <token>")
        try:
            token = auth_header.split(' ')[1] if ' ' in auth_header else auth_header
        except IndexError:
            return jsonify({"error": "Invalid authentication format"}), 401
        
        if token not in VALID_TOKENS:
            return jsonify({"error": "Invalid authentication token"}), 403
        
        # Add user info to request context
        request.user_id = VALID_TOKENS[token]
        return f(*args, **kwargs)
    return decorated_function

# Configure response headers (intentionally insecure for testing)
@app.after_request
def add_headers(response):
    # Intentionally exposing server information (security issue)
    response.headers['Server'] = 'nginx/1.18.0 (Ubuntu)'
    response.headers['X-Powered-By'] = 'Flask/2.0.1 Python/3.9.5'
    
    # Missing security headers (intentional for testing)
    # response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    # response.headers['Content-Security-Policy'] = "default-src 'self'"
    # response.headers['X-Frame-Options'] = 'DENY'
    # response.headers['X-Content-Type-Options'] = 'nosniff'
    
    return response

# Public endpoints (no authentication required)
@app.route('/api/v1/status', methods=['GET'])
@rate_limit_check
def api_status():
    """Public endpoint - API status check"""
    return jsonify({
        "status": "operational",
        "version": "1.0.0",
        "service": "RCS Messaging API"
    }), 200

@app.route('/api/v1/info', methods=['GET'])
def api_info():
    """Public endpoint - Service information (no rate limiting for testing)"""
    return jsonify({
        "service": "RCS Messaging API",
        "provider": "",
        "documentation": "/api/v1/docs",
        "features": ["messaging", "rich_media", "group_chat"]
    }), 200

# Protected endpoints (authentication required)
@app.route('/api/v1/messages', methods=['GET'])
@require_auth
@rate_limit_check
def get_messages():
    """Protected endpoint - Retrieve user messages"""
    return jsonify({
        "user_id": request.user_id,
        "messages": [
            {"id": 1, "from": "user_2", "content": "Hello!", "timestamp": "2024-05-18T10:30:00Z"},
            {"id": 2, "from": "user_3", "content": "Meeting at 3 PM", "timestamp": "2024-05-18T11:15:00Z"}
        ]
    }), 200

@app.route('/api/v1/messages/send', methods=['POST'])
@require_auth
@rate_limit_check
def send_message():
    """Protected endpoint - Send a message"""
    data = request.get_json()
    
    if not data or 'recipient' not in data or 'message' not in data:
        return jsonify({"error": "Missing required fields"}), 400
    
    return jsonify({
        "status": "sent",
        "message_id": "msg_" + str(int(time.time())),
        "sender": request.user_id,
        "recipient": data['recipient'],
        "timestamp": datetime.now().isoformat()
    }), 201

@app.route('/api/v1/profile', methods=['GET'])
@require_auth
def get_profile():
    """Protected endpoint - User profile (no rate limiting for testing)"""
    return jsonify({
        "user_id": request.user_id,
        "name": "Test User",
        "email": "test@example.com",
        "phone": "+1234567890",
        "created_at": "2024-01-01T00:00:00Z"
    }), 200

# Intentionally vulnerable endpoint (missing authentication)
@app.route('/api/v1/users/list', methods=['GET'])
@rate_limit_check
def list_users():
    """Vulnerable endpoint - Should require authentication but doesn't"""
    return jsonify({
        "users": [
            {"id": "user_1", "name": "Alice", "email": "alice@example.com"},
            {"id": "user_2", "name": "Bob", "email": "bob@example.com"},
            {"id": "admin_1", "name": "Admin User", "email": "admin@example.com"}
        ],
        "total": 3
    }), 200

# Admin endpoint
@app.route('/api/v1/admin/stats', methods=['GET'])
@require_auth
@rate_limit_check
def admin_stats():
    """Admin endpoint - System statistics"""
    if request.user_id != "admin_1":
        return jsonify({"error": "Insufficient permissions"}), 403
    
    return jsonify({
        "total_users": 3,
        "total_messages": 1247,
        "active_sessions": 15,
        "uptime": "15 days, 7 hours"
    }), 200

if __name__ == '__main__':
    print("=" * 60)
    print("Mock RCS API Server")
    print("=" * 60)
    print("\nAvailable Endpoints:")
    print("\nPublic Endpoints:")
    print("  GET  /api/v1/status       - API status check")
    print("  GET  /api/v1/info         - Service information")
    print("  GET  /api/v1/users/list   - User list (VULNERABLE - missing auth)")
    print("\nProtected Endpoints (require Authorization header):")
    print("  GET  /api/v1/messages     - Get messages")
    print("  POST /api/v1/messages/send - Send message")
    print("  GET  /api/v1/profile      - User profile")
    print("  GET  /api/v1/admin/stats  - Admin statistics")
    print("\nValid Tokens:")
    print("  test_token_123  (regular user)")
    print("  admin_token_456 (admin user)")
    print("\nRate Limit: {} requests per {} seconds".format(RATE_LIMIT, RATE_WINDOW))
    print("=" * 60)
    print("\nStarting server on http://127.0.0.1:5000")
    print("Press CTRL+C to stop\n")
    
    app.run(debug=True, host='127.0.0.1', port=5000)
