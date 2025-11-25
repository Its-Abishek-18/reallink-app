from flask import Flask, render_template, request, jsonify, send_from_directory, redirect, url_for
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_sqlalchemy import SQLAlchemy
import os
import json
from werkzeug.utils import secure_filename
from datetime import datetime
import uuid
import bcrypt

app = Flask(__name__)
app.config['SECRET_KEY'] = 'relink-secret-key-2023'
app.config['UPLOAD_FOLDER'] = 'static/uploads'
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///memories.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# Database Models
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    memories = db.relationship('Memory', backref='user', lazy=True)

class Memory(db.Model):
    id = db.Column(db.String(36), primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    filename = db.Column(db.String(300), nullable=False)
    original_filename = db.Column(db.String(300), nullable=False)
    file_type = db.Column(db.String(20), nullable=False)
    file_icon = db.Column(db.String(50), nullable=False)
    category = db.Column(db.String(50), nullable=False)
    tags = db.Column(db.Text)  # JSON string of tags
    notes = db.Column(db.Text)
    file_size = db.Column(db.Integer, nullable=False)
    upload_date = db.Column(db.DateTime, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# Allowed file extensions
ALLOWED_EXTENSIONS = {
    'image': {'png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp'},
    'video': {'mp4', 'mov', 'avi', 'mkv', 'webm'},
    'audio': {'mp3', 'wav', 'ogg', 'm4a'},
    'document': {'pdf', 'doc', 'docx', 'txt', 'ppt', 'pptx'}
}

def allowed_file(filename):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in \
           [ext for extensions in ALLOWED_EXTENSIONS.values() for ext in extensions]

def get_file_type(filename):
    extension = filename.rsplit('.', 1)[1].lower()
    for file_type, extensions in ALLOWED_EXTENSIONS.items():
        if extension in extensions:
            return file_type
    return 'other'

def get_file_icon(file_type):
    icons = {
        'image': 'fa-image',
        'video': 'fa-video',
        'audio': 'fa-music',
        'document': 'fa-file-alt',
        'other': 'fa-file'
    }
    return icons.get(file_type, 'fa-file')

def format_file_size(size):
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size < 1024.0:
            return f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{size:.1f} TB"

# Routes
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        data = request.get_json()
        user = User.query.filter_by(username=data['username']).first()
        if user and bcrypt.checkpw(data['password'].encode('utf-8'), user.password_hash):
            login_user(user)
            return jsonify({'success': True, 'message': 'Login successful'})
        return jsonify({'success': False, 'message': 'Invalid credentials'})
    return render_template('index.html')

@app.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    if User.query.filter_by(username=data['username']).first():
        return jsonify({'success': False, 'message': 'Username already exists'})
    if User.query.filter_by(email=data['email']).first():
        return jsonify({'success': False, 'message': 'Email already exists'})
    
    hashed_password = bcrypt.hashpw(data['password'].encode('utf-8'), bcrypt.gensalt())
    user = User(username=data['username'], email=data['email'], password_hash=hashed_password)
    db.session.add(user)
    db.session.commit()
    
    return jsonify({'success': True, 'message': 'Registration successful'})

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('index'))

@app.route('/api/memories', methods=['GET'])
@login_required
def get_memories():
    memories = Memory.query.filter_by(user_id=current_user.id).all()
    memories_data = []
    for memory in memories:
        memories_data.append({
            'id': memory.id,
            'title': memory.title,
            'filename': memory.filename,
            'original_filename': memory.original_filename,
            'file_type': memory.file_type,
            'file_icon': memory.file_icon,
            'category': memory.category,
            'tags': json.loads(memory.tags) if memory.tags else [],
            'notes': memory.notes,
            'file_size': memory.file_size,
            'formatted_size': format_file_size(memory.file_size),
            'upload_date': memory.upload_date.strftime('%Y-%m-%d %H:%M:%S'),
            'display_date': memory.upload_date.strftime('%B %d, %Y')
        })
    return jsonify(memories_data)

@app.route('/api/memories', methods=['POST'])
@login_required
def add_memory():
    try:
        if 'file' not in request.files:
            return jsonify({'error': 'No file provided'}), 400
        
        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'No file selected'}), 400
        
        if file and allowed_file(file.filename):
            filename = secure_filename(file.filename)
            unique_filename = f"{uuid.uuid4().hex}_{filename}"
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], unique_filename)
            
            file.save(filepath)
            file_size = os.path.getsize(filepath)
            
            title = request.form.get('title', 'Untitled Memory')
            category = request.form.get('category', 'other')
            tags = request.form.get('tags', '').split(',')
            tags = [tag.strip() for tag in tags if tag.strip()]
            notes = request.form.get('notes', '')
            
            file_type = get_file_type(filename)
            file_icon = get_file_icon(file_type)
            
            memory = Memory(
                id=str(uuid.uuid4()),
                title=title,
                filename=unique_filename,
                original_filename=filename,
                file_type=file_type,
                file_icon=file_icon,
                category=category,
                tags=json.dumps(tags),
                notes=notes,
                file_size=file_size,
                user_id=current_user.id
            )
            
            db.session.add(memory)
            db.session.commit()
            
            memory_data = {
                'id': memory.id,
                'title': memory.title,
                'filename': memory.filename,
                'original_filename': memory.original_filename,
                'file_type': memory.file_type,
                'file_icon': memory.file_icon,
                'category': memory.category,
                'tags': tags,
                'notes': memory.notes,
                'file_size': memory.file_size,
                'formatted_size': format_file_size(memory.file_size),
                'upload_date': memory.upload_date.strftime('%Y-%m-%d %H:%M:%S'),
                'display_date': memory.upload_date.strftime('%B %d, %Y')
            }
            
            return jsonify(memory_data)
        
        return jsonify({'error': 'File type not allowed'}), 400
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/memories/<memory_id>', methods=['DELETE'])
@login_required
def delete_memory(memory_id):
    try:
        memory = Memory.query.filter_by(id=memory_id, user_id=current_user.id).first()
        if memory:
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], memory.filename)
            if os.path.exists(filepath):
                os.remove(filepath)
            db.session.delete(memory)
            db.session.commit()
            return jsonify({'message': 'Memory deleted successfully'})
        return jsonify({'error': 'Memory not found'}), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/memories/search', methods=['GET'])
@login_required
def search_memories():
    query = request.args.get('q', '').lower()
    memories_query = Memory.query.filter_by(user_id=current_user.id)
    
    if query:
        memories_query = memories_query.filter(
            db.or_(
                Memory.title.ilike(f'%{query}%'),
                Memory.tags.ilike(f'%{query}%'),
                Memory.category.ilike(f'%{query}%')
            )
        )
    
    memories = memories_query.all()
    results = []
    for memory in memories:
        results.append({
            'id': memory.id,
            'title': memory.title,
            'filename': memory.filename,
            'original_filename': memory.original_filename,
            'file_type': memory.file_type,
            'file_icon': memory.file_icon,
            'category': memory.category,
            'tags': json.loads(memory.tags) if memory.tags else [],
            'notes': memory.notes,
            'file_size': memory.file_size,
            'formatted_size': format_file_size(memory.file_size),
            'upload_date': memory.upload_date.strftime('%Y-%m-%d %H:%M:%S'),
            'display_date': memory.upload_date.strftime('%B %d, %Y')
        })
    
    return jsonify(results)

@app.route('/api/analytics')
@login_required
def get_analytics():
    memories = Memory.query.filter_by(user_id=current_user.id).all()
    
    total_files = len(memories)
    total_size = sum(memory.file_size for memory in memories)
    
    type_breakdown = {}
    category_breakdown = {}
    for memory in memories:
        file_type = memory.file_type
        category = memory.category
        type_breakdown[file_type] = type_breakdown.get(file_type, 0) + 1
        category_breakdown[category] = category_breakdown.get(category, 0) + 1
    
    analytics = {
        'total_files': total_files,
        'total_size': total_size,
        'formatted_size': format_file_size(total_size),
        'type_breakdown': type_breakdown,
        'category_breakdown': category_breakdown
    }
    
    return jsonify(analytics)

@app.route('/static/uploads/<filename>')
def uploaded_file(filename):
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename)

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    app.run(debug=True, host='0.0.0.0', port=5000)