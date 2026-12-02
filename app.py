import os
import re
import socket
import uuid
from datetime import datetime
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_from_directory, abort
from tinydb import TinyDB, Query
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)


class PrefixMiddleware:
    def __init__(self, app, prefix=''):
        self.app = app
        self.prefix = prefix

    def __call__(self, environ, start_response):
        path = environ.get('PATH_INFO', '')
        if self.prefix and path.startswith(self.prefix):
            environ['PATH_INFO'] = path[len(self.prefix):] or '/'
            environ['SCRIPT_NAME'] = self.prefix
        return self.app(environ, start_response)


url_prefix = os.environ.get('URL_PREFIX', '').rstrip('/')
if url_prefix:
    app.wsgi_app = PrefixMiddleware(app.wsgi_app, prefix=url_prefix)

app.secret_key = os.environ.get('SECRET_KEY', 'cloudbox_secret_key_for_iis_session')

# Константа квоты для обычных пользователей: 30 ГБ в байтах
USER_QUOTA_BYTES = 30 * 1024 * 1024 * 1024  # 32 212 254 720 байт

# Ограничиваем максимальный размер загружаемого файла за один запрос (100 МБ)
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024

# Абсолютные пути к базе и папке хранения файлов (критично для работы под IIS)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, 'database.json')
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# Инициализация NoSQL базы данных TinyDB
db = TinyDB(DB_PATH, ensure_ascii=False, indent=2)
users_table = db.table('users')  # Коллекция аккаунтов
files_table = db.table('files')  # Коллекция метаданных загруженных файлов

UserQuery = Query()
FileQuery = Query()

IMAGE_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp'}

# Валидация email и список популярных одноразовых почтовых доменов
EMAIL_REGEX = re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
DISPOSABLE_DOMAINS = {
    '10minutemail.com', '10minutemail.net', 'temp-mail.org', 'tempmail.com',
    'guerrillamail.com', 'guerrillamail.net', 'mailinator.com', 'yopmail.com',
    'dropmail.me', 'mohmal.com', 'throwawaymail.com', 'trashmail.com',
    'getnada.com', 'dispostable.com', 'maildrop.cc', 'fakeinbox.com'
}


# ==============================================================================
# ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ И ДЕКОРАТОРЫ ПРАВ
# ==============================================================================

def format_size(size_bytes):
    """Переводит размер файла из байтов в читаемый вид (КБ, МБ, ГБ)."""
    if size_bytes == 0:
        return "0 Б"
    units = ['Б', 'КБ', 'МБ', 'ГБ']
    i = 0
    while size_bytes >= 1024 and i < len(units) - 1:
        size_bytes /= 1024.0
        i += 1
    return f"{size_bytes:.2f} {units[i]}"


def get_user_folder(username, user_id):
    """Возвращает безопасное имя личной папки пользователя и создает её в uploads/."""
    safe_username = secure_filename(username) or f"user_{user_id}"
    user_dir = os.path.join(UPLOAD_FOLDER, safe_username)
    os.makedirs(user_dir, exist_ok=True)
    return safe_username, user_dir


def validate_email_address(email):
    """Проверяет формат email, домен на одноразовость и его существование в DNS."""
    if not EMAIL_REGEX.match(email):
        return False, 'Некорректный формат электронной почты.'

    domain = email.split('@', 1)[1].lower()
    if domain in DISPOSABLE_DOMAINS:
        return False, 'Использование временных (одноразовых) почтовых сервисов запрещено.'

    try:
        socket.getaddrinfo(domain, None)
    except socket.gaierror:
        return False, f'Почтовый домен «{domain}» не существует. Проверьте адрес.'

    return True, ''


def init_default_admin():
    """Создает стандартного администратора (admin / admin) при пустой базе."""
    if len(users_table) == 0:
        users_table.insert({
            'username': 'admin',
            'email': 'admin@cloudbox.local',
            'password': generate_password_hash('Nk05uchi02-1969!'),
            'role': 'admin'
        })


def login_required(f):
    """Разрешает доступ только авторизованным пользователям."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Войдите в аккаунт для работы с диском.', 'error')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    """Разрешает доступ только администраторам."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session or session.get('role') != 'admin':
            flash('Доступ запрещен: раздел только для администратора.', 'error')
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated


init_default_admin()


# ==============================================================================
# ОСНОВНЫЕ МАРШРУТЫ ОБЛАЧНОГО ДИСКА
# ==============================================================================

@app.route('/')
@login_required
def index():
    """Личный облачный диск пользователя с расчетом занятой квоты."""
    user = users_table.get(doc_id=session['user_id'])
    if not user:
        session.clear()
        return redirect(url_for('login'))

    user_files = files_table.search(FileQuery.owner_id == session['user_id'])
    user_files.reverse()

    used_bytes = sum(f.get('size_bytes', 0) for f in user_files)
    is_admin = (user.get('role') == 'admin')

    if is_admin:
        quota_str = "Безлимит"
        usage_percent = 0
    else:
        quota_str = format_size(USER_QUOTA_BYTES)
        usage_percent = min(round((used_bytes / USER_QUOTA_BYTES) * 100, 1), 100)

    return render_template(
        'index.html',
        user=user,
        files=user_files,
        total_size=format_size(used_bytes),
        quota_str=quota_str,
        usage_percent=usage_percent,
        is_admin=is_admin
    )


@app.route('/upload', methods=['POST'])
@login_required
def upload_file():
    """Принимает файлы в личную папку пользователя и проверяет лимит в 30 ГБ для роли user."""
    uploaded_files = request.files.getlist('files')
    if not uploaded_files or uploaded_files[0].filename == '':
        flash('Выберите хотя бы один файл для загрузки.', 'error')
        return redirect(url_for('index'))

    is_admin = (session.get('role') == 'admin')

    existing_files = files_table.search(FileQuery.owner_id == session['user_id'])
    current_used = sum(f.get('size_bytes', 0) for f in existing_files)

    incoming_size = 0
    for file in uploaded_files:
        if file and file.filename:
            file.seek(0, os.SEEK_END)
            incoming_size += file.tell()
            file.seek(0)

    if not is_admin and (current_used + incoming_size > USER_QUOTA_BYTES):
        free_space = max(0, USER_QUOTA_BYTES - current_used)
        flash(
            f'Недостаточно места на диске! Лимит: 30 ГБ. '
            f'Свободно: {format_size(free_space)}, а размер загружаемых файлов: {format_size(incoming_size)}.',
            'error'
        )
        return redirect(url_for('index'))

    user_folder_name, user_dir_path = get_user_folder(session['username'], session['user_id'])

    count = 0
    for file in uploaded_files:
        if file and file.filename:
            original_name = file.filename
            ext = original_name.rsplit('.', 1)[1].lower() if '.' in original_name else ''
            unique_file = f"{uuid.uuid4().hex}.{ext}" if ext else uuid.uuid4().hex
            save_path = os.path.join(user_dir_path, unique_file)

            file.save(save_path)
            size_bytes = os.path.getsize(save_path)

            stored_name = f"{user_folder_name}/{unique_file}"

            files_table.insert({
                'owner_id': session['user_id'],
                'owner_name': session['username'],
                'original_name': original_name,
                'stored_name': stored_name,
                'ext': ext.upper() if ext else 'FILE',
                'is_image': ext in IMAGE_EXTENSIONS,
                'size_bytes': size_bytes,
                'size_str': format_size(size_bytes),
                'is_public': False,
                'share_token': uuid.uuid4().hex[:12],
                'date': datetime.now().strftime('%d.%m.%Y %H:%M')
            })
            count += 1

    flash(f'Успешно загружено файлов: {count}.', 'success')
    return redirect(url_for('index'))


@app.route('/download/<int:file_id>')
@login_required
def download_file(file_id):
    """Скачивание личного файла с сервера (доступно владельцу или админу)."""
    f = files_table.get(doc_id=file_id)
    if not f:
        abort(404)

    if f['owner_id'] != session['user_id'] and session.get('role') != 'admin':
        flash('У вас нет прав на скачивание этого файла.', 'error')
        return redirect(url_for('index'))

    return send_from_directory(UPLOAD_FOLDER, f['stored_name'], as_attachment=True, download_name=f['original_name'])


@app.route('/toggle_share/<int:file_id>', methods=['POST'])
@login_required
def toggle_share(file_id):
    """Включает или отключает публичный доступ к файлу по ссылке."""
    f = files_table.get(doc_id=file_id)
    if f and (f['owner_id'] == session['user_id'] or session.get('role') == 'admin'):
        new_state = not f.get('is_public', False)
        files_table.update({'is_public': new_state}, doc_ids=[file_id])
        if new_state:
            flash('Публичный доступ по ссылке открыт! Нажмите кнопку «Ссылка», чтобы скопировать её.', 'success')
        else:
            flash('Публичный доступ к файлу закрыт.', 'success')
    return redirect(url_for('index'))


@app.route('/delete_file/<int:file_id>', methods=['POST'])
@login_required
def delete_file(file_id):
    """Удаляет файл физически из личной папки на сервере и из NoSQL базы."""
    f = files_table.get(doc_id=file_id)
    if f and (f['owner_id'] == session['user_id'] or session.get('role') == 'admin'):
        file_path = os.path.join(UPLOAD_FOLDER, os.path.normpath(f['stored_name']))
        if os.path.exists(file_path):
            os.remove(file_path)
        files_table.remove(doc_ids=[file_id])
        flash(f"Файл «{f['original_name']}» удален с сервера.", 'success')

    if request.referrer and '/admin' in request.referrer:
        return redirect(url_for('admin_panel'))
    return redirect(url_for('index'))


# ==============================================================================
# ПУБЛИЧНЫЕ МАРШРУТЫ ДЛЯ ССЫЛКИ "ПОДЕЛИТЬСЯ" (РАБОТАЮТ БЕЗ АВТОРИЗАЦИИ)
# ==============================================================================

@app.route('/share/<token>')
def public_share(token):
    """Страница просмотра и скачивания файла по публичной ссылке."""
    f = files_table.get(FileQuery.share_token == token)
    if not f or not f.get('is_public'):
        flash('Ссылка недействительна или владелец закрыл доступ к файлу.', 'error')
        return redirect(url_for('login'))
    return render_template('share.html', file=f)


@app.route('/share/<token>/download')
def public_download(token):
    """Прямое скачивание файла по публичной ссылке."""
    f = files_table.get(FileQuery.share_token == token)
    if not f or not f.get('is_public'):
        abort(404)
    return send_from_directory(UPLOAD_FOLDER, f['stored_name'], as_attachment=True, download_name=f['original_name'])


@app.route('/share/<token>/raw')
def public_raw(token):
    """Отдает картинку для отображения превью на публичной странице."""
    f = files_table.get(FileQuery.share_token == token)
    if not f or not f.get('is_public'):
        abort(404)
    return send_from_directory(UPLOAD_FOLDER, f['stored_name'], as_attachment=False)


# ==============================================================================
# АВТОРИЗАЦИЯ И РЕГИСТРАЦИЯ
# ==============================================================================

@app.route('/register', methods=['GET', 'POST'])
def register():
    if 'user_id' in session:
        return redirect(url_for('index'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')

        if not username or not email or not password:
            flash('Заполните все поля для регистрации.', 'error')
            return redirect(url_for('register'))

        if len(username) < 3 or len(username) > 32:
            flash('Логин должен содержать от 3 до 32 символов.', 'error')
            return redirect(url_for('register'))

        if len(password) < 4:
            flash('Пароль должен содержать минимум 4 символа.', 'error')
            return redirect(url_for('register'))

        is_valid_email, email_error = validate_email_address(email)
        if not is_valid_email:
            flash(email_error, 'error')
            return redirect(url_for('register'))

        # Проверка уникальности логина (без учета регистра)
        existing_user = users_table.get(UserQuery.username.test(lambda u: u.lower() == username.lower()))
        if existing_user:
            flash('Этот логин уже занят.', 'error')
            return redirect(url_for('register'))

        # Проверка уникальности email (без учета регистра)
        existing_email = users_table.get(UserQuery.email.test(lambda e: (e or '').lower() == email))
        if existing_email:
            flash('Аккаунт с такой электронной почтой уже зарегистрирован.', 'error')
            return redirect(url_for('register'))

        users_table.insert({
            'username': username,
            'email': email,
            'password': generate_password_hash(password),
            'role': 'user'
        })
        flash('Регистрация прошла успешно! Войдите в аккаунт.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('index'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        user = users_table.get(UserQuery.username == username)
        if user and check_password_hash(user['password'], password):
            session['user_id'] = user.doc_id
            session['username'] = user['username']
            session['role'] = user['role']
            return redirect(url_for('index'))
        else:
            flash('Неверный логин или пароль.', 'error')

    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    flash('Вы вышли из системы.', 'success')
    return redirect(url_for('login'))


# ==============================================================================
# РУКОПИСНАЯ АДМИН-ПАНЕЛЬ
# ==============================================================================

@app.route('/admin')
@admin_required
def admin_panel():
    all_users = users_table.all()
    all_files = files_table.all()
    all_files.reverse()

    total_bytes = sum(f.get('size_bytes', 0) for f in all_files)
    return render_template(
        'admin.html',
        users=all_users,
        files=all_files,
        total_server_size=format_size(total_bytes)
    )


@app.route('/admin/toggle_role/<int:user_id>', methods=['POST'])
@admin_required
def toggle_role(user_id):
    if user_id == session['user_id']:
        flash('Нельзя изменить роль самому себе.', 'error')
        return redirect(url_for('admin_panel'))

    user = users_table.get(doc_id=user_id)
    if user:
        new_role = 'admin' if user['role'] == 'user' else 'user'
        users_table.update({'role': new_role}, doc_ids=[user_id])
        flash(f"Роль пользователя {user['username']} изменена на {new_role}.", 'success')

    return redirect(url_for('admin_panel'))


@app.route('/admin/delete_user/<int:user_id>', methods=['POST'])
@admin_required
def delete_user(user_id):
    if user_id == session['user_id']:
        flash('Нельзя удалить собственный аккаунт.', 'error')
        return redirect(url_for('admin_panel'))

    user = users_table.get(doc_id=user_id)
    if user:
        user_files = files_table.search(FileQuery.owner_id == user_id)
        for f in user_files:
            file_path = os.path.join(UPLOAD_FOLDER, os.path.normpath(f['stored_name']))
            if os.path.exists(file_path):
                os.remove(file_path)
            files_table.remove(doc_ids=[f.doc_id])

        safe_username = secure_filename(user['username'])
        if safe_username:
            user_dir = os.path.join(UPLOAD_FOLDER, safe_username)
            if os.path.isdir(user_dir) and not os.listdir(user_dir):
                os.rmdir(user_dir)

        users_table.remove(doc_ids=[user_id])
        flash(f"Пользователь {user['username']} и его файлы удалены.", 'success')

    return redirect(url_for('admin_panel'))


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(debug=False, host='0.0.0.0', port=port)