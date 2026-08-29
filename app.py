from flask import Flask, render_template, request, jsonify, send_from_directory, redirect, url_for
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import text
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

@login_manager.unauthorized_handler
def unauthorized():
    if request.path.startswith('/api/'):
        return jsonify({'error': 'Authentication required', 'authenticated': False}), 401
    return redirect(url_for('index'))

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
    is_favorite = db.Column(db.Boolean, default=False, nullable=False)
    is_trashed = db.Column(db.Boolean, default=False, nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# Allowed file extensions
ALLOWED_EXTENSIONS = {
    'image': {'png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp', 'svg'},
    'video': {'mp4', 'mov', 'avi', 'mkv', 'webm'},
    'audio': {'mp3', 'wav', 'ogg', 'm4a', 'flac'},
    'document': {'pdf', 'doc', 'docx', 'txt', 'ppt', 'pptx', 'xls', 'xlsx', 'md'}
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

def memory_to_dict(memory):
    tags_list = []
    if memory.tags:
        try:
            tags_list = json.loads(memory.tags)
        except Exception:
            tags_list = [t.strip() for t in memory.tags.split(',') if t.strip()]
            
    return {
        'id': memory.id,
        'title': memory.title,
        'filename': memory.filename,
        'original_filename': memory.original_filename,
        'file_type': memory.file_type,
        'file_icon': memory.file_icon,
        'category': memory.category,
        'tags': tags_list,
        'notes': memory.notes or '',
        'file_size': memory.file_size,
        'formatted_size': format_file_size(memory.file_size),
        'upload_date': memory.upload_date.strftime('%Y-%m-%d %H:%M:%S') if memory.upload_date else '',
        'display_date': memory.upload_date.strftime('%B %d, %Y') if memory.upload_date else '',
        'is_favorite': bool(getattr(memory, 'is_favorite', False)),
        'is_trashed': bool(getattr(memory, 'is_trashed', False))
    }

# Routes
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        data = request.get_json() or {}
        username = data.get('username', '').strip()
        password = data.get('password', '')
        
        user = User.query.filter_by(username=username).first()
        if user:
            pw_hash = user.password_hash if isinstance(user.password_hash, bytes) else user.password_hash.encode('utf-8')
            if bcrypt.checkpw(password.encode('utf-8'), pw_hash):
                login_user(user)
                return jsonify({
                    'success': True, 
                    'message': 'Login successful',
                    'user': {
                        'id': user.id,
                        'username': user.username,
                        'email': user.email
                    }
                })
        return jsonify({'success': False, 'message': 'Invalid username or password'})
    return render_template('index.html')

@app.route('/register', methods=['POST'])
def register():
    data = request.get_json() or {}
    username = data.get('username', '').strip()
    email = data.get('email', '').strip()
    password = data.get('password', '')

    if not username or not email or not password:
        return jsonify({'success': False, 'message': 'All fields are required'})

    if User.query.filter_by(username=username).first():
        return jsonify({'success': False, 'message': 'Username already exists'})
    if User.query.filter_by(email=email).first():
        return jsonify({'success': False, 'message': 'Email already exists'})
    
    hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    user = User(username=username, email=email, password_hash=hashed_password)
    db.session.add(user)
    db.session.commit()
    
    return jsonify({'success': True, 'message': 'Registration successful! You can now log in.'})

@app.route('/logout')
def logout():
    logout_user()
    if request.headers.get('Accept') == 'application/json':
        return jsonify({'success': True, 'message': 'Logged out successfully'})
    return redirect(url_for('index'))

@app.route('/api/auth/status', methods=['GET'])
def auth_status():
    if current_user.is_authenticated:
        return jsonify({
            'authenticated': True,
            'id': current_user.id,
            'username': current_user.username,
            'email': current_user.email,
            'created_at': current_user.created_at.strftime('%B %d, %Y') if current_user.created_at else ''
        })
    return jsonify({'authenticated': False})

@app.route('/api/user/password', methods=['POST'])
@login_required
def update_password():
    data = request.get_json() or {}
    current_pw = data.get('current_password', '')
    new_pw = data.get('new_password', '')
    
    if not current_pw or not new_pw:
        return jsonify({'success': False, 'message': 'Current and new passwords are required'}), 400
    
    pw_hash = current_user.password_hash if isinstance(current_user.password_hash, bytes) else current_user.password_hash.encode('utf-8')
    if not bcrypt.checkpw(current_pw.encode('utf-8'), pw_hash):
        return jsonify({'success': False, 'message': 'Incorrect current password'}), 400
    
    if len(new_pw) < 6:
        return jsonify({'success': False, 'message': 'New password must be at least 6 characters'}), 400
        
    current_user.password_hash = bcrypt.hashpw(new_pw.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    db.session.commit()
    return jsonify({'success': True, 'message': 'Password updated successfully'})

@app.route('/api/memories', methods=['GET'])
@login_required
def get_memories():
    trashed = request.args.get('trashed', 'false').lower() == 'true'
    favorite = request.args.get('favorite', 'false').lower() == 'true'
    category = request.args.get('category')
    tag = request.args.get('tag')
    
    query = Memory.query.filter_by(user_id=current_user.id, is_trashed=trashed)
    
    if favorite and not trashed:
        query = query.filter_by(is_favorite=True)
    if category and category != 'all':
        query = query.filter_by(category=category)
    
    memories = query.order_by(Memory.upload_date.desc()).all()
    results = [memory_to_dict(m) for m in memories]
    
    if tag:
        tag_lower = tag.lower()
        results = [m for m in results if any(tag_lower == t.lower() for t in m['tags'])]
        
    return jsonify(results)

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
            upload_dir = os.path.abspath(app.config['UPLOAD_FOLDER'])
            os.makedirs(upload_dir, exist_ok=True)
            filepath = os.path.join(upload_dir, unique_filename)
            
            file.save(filepath)
            file_size = os.path.getsize(filepath)
            
            title = request.form.get('title', '').strip() or filename.rsplit('.', 1)[0]
            category = request.form.get('category', 'other')
            tags_raw = request.form.get('tags', '').split(',')
            tags = [tag.strip() for tag in tags_raw if tag.strip()]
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
                is_favorite=False,
                is_trashed=False,
                user_id=current_user.id
            )
            
            db.session.add(memory)
            db.session.commit()
            
            return jsonify(memory_to_dict(memory))
        
        return jsonify({'error': 'File type not supported'}), 400
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/memories/<memory_id>', methods=['PUT', 'POST'])
@login_required
def update_memory(memory_id):
    try:
        memory = Memory.query.filter_by(id=memory_id, user_id=current_user.id).first()
        if not memory:
            return jsonify({'error': 'Memory not found'}), 404
        
        data = request.get_json() or {}
        if 'title' in data:
            memory.title = data['title'].strip() or memory.title
        if 'category' in data:
            memory.category = data['category']
        if 'tags' in data:
            if isinstance(data['tags'], list):
                memory.tags = json.dumps([t.strip() for t in data['tags'] if t.strip()])
            else:
                tags = [t.strip() for t in str(data['tags']).split(',') if t.strip()]
                memory.tags = json.dumps(tags)
        if 'notes' in data:
            memory.notes = data['notes']
        if 'is_favorite' in data:
            memory.is_favorite = bool(data['is_favorite'])
            
        db.session.commit()
        return jsonify({'success': True, 'memory': memory_to_dict(memory)})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/memories/<memory_id>/favorite', methods=['POST'])
@login_required
def toggle_favorite(memory_id):
    try:
        memory = Memory.query.filter_by(id=memory_id, user_id=current_user.id).first()
        if not memory:
            return jsonify({'error': 'Memory not found'}), 404
        memory.is_favorite = not bool(memory.is_favorite)
        db.session.commit()
        return jsonify({'success': True, 'is_favorite': memory.is_favorite, 'id': memory.id})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/memories/<memory_id>/trash', methods=['POST'])
@login_required
def trash_memory(memory_id):
    try:
        memory = Memory.query.filter_by(id=memory_id, user_id=current_user.id).first()
        if not memory:
            return jsonify({'error': 'Memory not found'}), 404
        memory.is_trashed = True
        db.session.commit()
        return jsonify({'success': True, 'message': 'Memory moved to Trash', 'id': memory.id})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/memories/<memory_id>/restore', methods=['POST'])
@login_required
def restore_memory(memory_id):
    try:
        memory = Memory.query.filter_by(id=memory_id, user_id=current_user.id).first()
        if not memory:
            return jsonify({'error': 'Memory not found'}), 404
        memory.is_trashed = False
        db.session.commit()
        return jsonify({'success': True, 'message': 'Memory restored from Trash', 'id': memory.id})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/memories/<memory_id>', methods=['DELETE'])
@login_required
def delete_or_trash_memory(memory_id):
    return trash_memory(memory_id)

@app.route('/api/memories/<memory_id>/permanent', methods=['DELETE'])
@login_required
def permanent_delete_memory(memory_id):
    try:
        memory = Memory.query.filter_by(id=memory_id, user_id=current_user.id).first()
        if memory:
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], memory.filename)
            if os.path.exists(filepath):
                try:
                    os.remove(filepath)
                except Exception as ex:
                    print(f"Warning removing file: {ex}")
            db.session.delete(memory)
            db.session.commit()
            return jsonify({'success': True, 'message': 'Memory permanently deleted'})
        return jsonify({'error': 'Memory not found'}), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/memories/trash/empty', methods=['DELETE'])
@login_required
def empty_trash():
    try:
        trashed_memories = Memory.query.filter_by(user_id=current_user.id, is_trashed=True).all()
        for memory in trashed_memories:
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], memory.filename)
            if os.path.exists(filepath):
                try:
                    os.remove(filepath)
                except Exception:
                    pass
            db.session.delete(memory)
        db.session.commit()
        return jsonify({'success': True, 'message': f'{len(trashed_memories)} memories permanently removed'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/memories/tags', methods=['GET'])
@login_required
def get_tags():
    memories = Memory.query.filter_by(user_id=current_user.id, is_trashed=False).all()
    tag_counts = {}
    category_counts = {}
    for memory in memories:
        cat = memory.category or 'other'
        category_counts[cat] = category_counts.get(cat, 0) + 1
        
        if memory.tags:
            try:
                tags = json.loads(memory.tags)
                for t in tags:
                    t_clean = t.strip()
                    if t_clean:
                        tag_counts[t_clean] = tag_counts.get(t_clean, 0) + 1
            except Exception:
                pass
                
    return jsonify({
        'tags': tag_counts,
        'categories': category_counts,
        'total_active': len(memories)
    })

@app.route('/api/memories/search', methods=['GET'])
@login_required
def search_memories():
    query = request.args.get('q', '').strip().lower()
    memories_query = Memory.query.filter_by(user_id=current_user.id, is_trashed=False)
    
    if query:
        memories_query = memories_query.filter(
            db.or_(
                Memory.title.ilike(f'%{query}%'),
                Memory.tags.ilike(f'%{query}%'),
                Memory.notes.ilike(f'%{query}%'),
                Memory.category.ilike(f'%{query}%')
            )
        )
    
    memories = memories_query.order_by(Memory.upload_date.desc()).all()
    return jsonify([memory_to_dict(m) for m in memories])

@app.route('/api/analytics')
@login_required
def get_analytics():
    all_memories = Memory.query.filter_by(user_id=current_user.id).all()
    active_memories = [m for m in all_memories if not m.is_trashed]
    trashed_memories = [m for m in all_memories if m.is_trashed]
    favorite_memories = [m for m in active_memories if m.is_favorite]
    
    total_files = len(active_memories)
    total_size = sum(m.file_size for m in active_memories)
    
    type_breakdown = {'image': 0, 'video': 0, 'audio': 0, 'document': 0, 'other': 0}
    category_breakdown = {}
    for memory in active_memories:
        ftype = memory.file_type if memory.file_type in type_breakdown else 'other'
        type_breakdown[ftype] = type_breakdown.get(ftype, 0) + 1
        cat = memory.category or 'other'
        category_breakdown[cat] = category_breakdown.get(cat, 0) + 1
    
    analytics = {
        'total_files': total_files,
        'total_size': total_size,
        'formatted_size': format_file_size(total_size),
        'favorites_count': len(favorite_memories),
        'trashed_count': len(trashed_memories),
        'type_breakdown': type_breakdown,
        'category_breakdown': category_breakdown
    }
    
    return jsonify(analytics)

@app.route('/static/uploads/<filename>')
def uploaded_file(filename):
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename)

def init_db():
    with app.app_context():
        db.create_all()
        try:
            with db.engine.connect() as conn:
                result = conn.execute(text("PRAGMA table_info(memory)"))
                columns = [row[1] for row in result]
                if 'is_favorite' not in columns:
                    conn.execute(text("ALTER TABLE memory ADD COLUMN is_favorite BOOLEAN DEFAULT 0"))
                if 'is_trashed' not in columns:
                    conn.execute(text("ALTER TABLE memory ADD COLUMN is_trashed BOOLEAN DEFAULT 0"))
                conn.commit()
        except Exception as e:
            print(f"Database migration notice: {e}")

if __name__ == '__main__':
    init_db()
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    app.run(debug=True, host='0.0.0.0', port=5000)