from flask import Blueprint, request, jsonify
from flask_jwt_extended import create_access_token, get_jwt_identity, jwt_required
from werkzeug.security import generate_password_hash, check_password_hash
import uuid
from datetime import datetime

# Assuming local_database is accessible
from local_database import get_local_db

auth_bp = Blueprint('auth', __name__)

@auth_bp.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    if not data or not data.get('email') or not data.get('password'):
        return jsonify({'error': 'Email and password required'}), 400
    
    email = data['email']
    password = data['password']
    full_name = data.get('full_name', '')
    
    db = get_local_db()
    existing_user = db.get_user_by_email(email)
    
    if existing_user:
        return jsonify({'error': 'User already exists'}), 400
        
    password_hash = generate_password_hash(password)
    user_id = str(uuid.uuid4())
    
    user_data = {
        'id': user_id,
        'email': email,
        'password_hash': password_hash,
        'full_name': full_name,
        'role': 'user'
    }
    
    result = db.create_user(user_data)
    if 'error' in result:
        return jsonify({'error': 'Failed to create user', 'details': result['error']}), 500
        
    access_token = create_access_token(identity=user_id)
    return jsonify({
        'message': 'User registered successfully',
        'access_token': access_token,
        'user': {
            'id': user_id,
            'email': email,
            'full_name': full_name,
            'role': 'user'
        }
    }), 201

@auth_bp.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    if not data or not data.get('email') or not data.get('password'):
        return jsonify({'error': 'Email and password required'}), 400
        
    email = data['email']
    password = data['password']
    
    db = get_local_db()
    user = db.get_user_by_email(email)
    
    if not user or not check_password_hash(user['password_hash'], password):
        return jsonify({'error': 'Invalid email or password'}), 401
        
    access_token = create_access_token(identity=user['id'])
    
    return jsonify({
        'message': 'Login successful',
        'access_token': access_token,
        'user': {
            'id': user['id'],
            'email': user['email'],
            'full_name': user['full_name'],
            'role': user['role']
        }
    }), 200

@auth_bp.route('/me', methods=['GET'])
@jwt_required()
def get_current_user():
    current_user_id = get_jwt_identity()
    db = get_local_db()
    
    user = db.get_user_by_id(current_user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404
        
    return jsonify({
        'user': {
            'id': user['id'],
            'email': user['email'],
            'full_name': user['full_name'],
            'role': user['role']
        }
    }), 200
