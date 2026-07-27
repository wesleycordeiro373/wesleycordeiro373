from flask import Flask, render_template, request, redirect, url_for, session, jsonify, flash
import sqlite3
import bcrypt
import datetime
import os
import smtplib
import logging
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import stripe
from dotenv import load_dotenv
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from email_validator import validate_email, EmailNotValidError
import secrets
from datetime import timedelta

# ── CARREGAR VARIÁVEIS DE AMBIENTE ──
load_dotenv()

# ── CONFIGURAÇÃO DE LOGGING ──
logging.basicConfig(
    level=logging.ERROR,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('app.log'),
        logging.StreamHandler()
    ]
)

# ── APP ──
app = Flask(__name__)

# ── CONFIGURAÇÕES DE SEGURANÇA ──
app.secret_key = os.getenv('SECRET_KEY')
if not app.secret_key:
    raise ValueError("SECRET_KEY não configurada no .env")

app.config.update(
    SESSION_COOKIE_SECURE=os.getenv('BASE_URL', '').startswith('https'),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    PERMANENT_SESSION_LIFETIME=timedelta(days=7)
)

# ── RATE LIMITING ──
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"]
)

# ── STRIPE ──
stripe.api_key = os.getenv('STRIPE_SECRET_KEY')
if not stripe.api_key or stripe.api_key == 'sk_test_...':
    logging.warning("STRIPE_SECRET_KEY não configurada corretamente")

# ── EMAIL ──
SMTP_SERVER = os.getenv('SMTP_SERVER', 'smtp.gmail.com')
SMTP_PORT = int(os.getenv('SMTP_PORT', 587))
SMTP_EMAIL = os.getenv('SMTP_EMAIL')
SMTP_PASSWORD = os.getenv('SMTP_PASSWORD')

# ── CONFIGURAÇÕES ──
BASE_URL = os.getenv('BASE_URL', 'http://localhost:5000')
TERAPEUTA_EMAIL = 'leomardosantos34@gmail.com'
TERAPEUTA_TELEFONE = '51 98322-1515'

# Status válidos para fichas
STATUS_VALIDOS = ['pendente', 'em_atendimento', 'concluido']

# ── BANCO DE DADOS ──
def init_db():
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    
    # Tabela de usuários (com is_admin)
    c.execute('''CREATE TABLE IF NOT EXISTS usuarios
                 (id INTEGER PRIMARY KEY, 
                  nome TEXT, 
                  email TEXT UNIQUE, 
                  senha TEXT, 
                  plano TEXT,
                  data_cadastro TEXT,
                  is_admin INTEGER DEFAULT 0)''')
    
    # Tabela de fichas de atendimento
    c.execute('''CREATE TABLE IF NOT EXISTS fichas_atendimento
                 (id INTEGER PRIMARY KEY, 
                  usuario_id INTEGER,
                  nome_completo TEXT, 
                  email TEXT, 
                  telefone TEXT, 
                  horario_preferido TEXT, 
                  resumo_motivo TEXT,
                  nivel_urgencia TEXT,
                  data_criacao TEXT,
                  status TEXT,
                  terapeuta_responsavel TEXT,
                  duracao_minutos INTEGER,
                  FOREIGN KEY(usuario_id) REFERENCES usuarios(id))''')
    
    # Tabela de pagamentos
    c.execute('''CREATE TABLE IF NOT EXISTS pagamentos
                 (id INTEGER PRIMARY KEY,
                  usuario_id INTEGER,
                  valor TEXT,
                  plano TEXT,
                  stripe_session_id TEXT,
                  status TEXT,
                  data_pagamento TEXT,
                  FOREIGN KEY(usuario_id) REFERENCES usuarios(id))''')
    
    # Tabela de feedbacks
    c.execute('''CREATE TABLE IF NOT EXISTS feedbacks
                 (id INTEGER PRIMARY KEY,
                  usuario_id INTEGER,
                  ficha_id INTEGER,
                  avaliacao INTEGER,
                  comentario TEXT,
                  data_feedback TEXT,
                  FOREIGN KEY(usuario_id) REFERENCES usuarios(id),
                  FOREIGN KEY(ficha_id) REFERENCES fichas_atendimento(id))''')
    
    # Criar admin padrão se não existir
    admin_email = 'admin@sosemocional.com'
    c.execute("SELECT id FROM usuarios WHERE email = ?", (admin_email,))
    if not c.fetchone():
        # Gerar hash da senha e armazenar como string
        senha_admin = bcrypt.hashpw('admin123'.encode('utf-8'), bcrypt.gensalt())
        senha_admin_str = senha_admin.decode('utf-8')
        c.execute("""INSERT INTO usuarios (nome, email, senha, plano, data_cadastro, is_admin) 
                     VALUES (?, ?, ?, ?, ?, ?)""",
                  ('Administrador', admin_email, senha_admin_str, 'admin', 
                   datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), 1))
    
    conn.commit()
    conn.close()

init_db()

# ── FUNÇÃO DE MIGRAÇÃO DE SENHAS (executar uma vez se necessário) ──
def migrar_senhas():
    """Converte todas as senhas para o formato correto se necessário"""
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("SELECT id, senha FROM usuarios")
    users = c.fetchall()
    
    migrados = 0
    for user in users:
        user_id, senha = user
        # Se a senha for string e não começar com $2b$, pode ser texto plano
        if isinstance(senha, str) and not senha.startswith('$2b$'):
            try:
                # Recriar hash da senha (assumindo que é texto plano)
                nova_senha = bcrypt.hashpw(senha.encode('utf-8'), bcrypt.gensalt())
                nova_senha_str = nova_senha.decode('utf-8')
                c.execute("UPDATE usuarios SET senha = ? WHERE id = ?", (nova_senha_str, user_id))
                migrados += 1
                logging.info(f"Senha do usuário {user_id} migrada")
            except Exception as e:
                logging.error(f"Erro ao migrar senha do usuário {user_id}: {e}")
    
    conn.commit()
    conn.close()
    print(f"✅ Migração de senhas concluída! {migrados} senhas migradas.")

# ── FUNÇÕES AUXILIARES ──

def validar_email(email):
    try:
        validate_email(email)
        return True
    except EmailNotValidError:
        return False

def analisar_urgencia(texto):
    texto = texto.lower()
    
    palavras_alta = [
        'suicídio', 'suicidio', 'matar', 'morrer', 'acabar com a vida', 
        'crise', 'desespero', 'pânico', 'ataque', 'lâmina', 'corda', 
        'comprimido', 'overdose', 'desmaiar', 'sangue', 'hospital',
        'cortar', 'ferir', 'machucar', 'acabar', 'desistir'
    ]
    
    palavras_media = [
        'depressão', 'depressao', 'ansiedade', 'chorar', 'angústia', 'angustia',
        'medo', 'pavor', 'solidão', 'solidao', 'abandono', 'traição', 'traicao',
        'luto', 'perda', 'violência', 'violencia', 'abuso', 'assédio', 'assedio',
        'dormir', 'insônia', 'insonia', 'pesadelo', 'terror noturno',
        'estresse', 'stress', 'burnout', 'exaustão', 'exaustao'
    ]
    
    for palavra in palavras_alta:
        if palavra in texto:
            return 'ALTA'
    
    for palavra in palavras_media:
        if palavra in texto:
            return 'MEDIA'
    
    return 'BAIXA'

def validar_horario_atendimento(horario_str):
    try:
        if ':' not in horario_str:
            return False
        hora = int(horario_str.split(':')[0])
        minutos = int(horario_str.split(':')[1])
        minutos_totais = hora * 60 + minutos
        return 1020 <= minutos_totais <= 1320  # 17:00 às 22:00
    except:
        return False

def enviar_email_terapeuta(ficha, plano_usuario):
    try:
        if not SMTP_EMAIL or not SMTP_PASSWORD:
            logging.error("Credenciais de email não configuradas")
            return False
        
        mensagem = MIMEMultipart()
        mensagem['From'] = SMTP_EMAIL
        mensagem['To'] = TERAPEUTA_EMAIL
        mensagem['Subject'] = f"🔔 NOVA FICHA - {ficha[6]} - Plano: {plano_usuario}"
        
        horario_map = {
            '17:00': '17:00', '17:30': '17:30', '18:00': '18:00',
            '18:30': '18:30', '19:00': '19:00', '19:30': '19:30',
            '20:00': '20:00', '20:30': '20:30', '21:00': '21:00',
            '21:30': '21:30', '22:00': '22:00'
        }
        horario_legivel = horario_map.get(ficha[5], ficha[5])
        
        corpo = f"""
        <html>
        <head>
            <style>
                body {{ font-family: Arial, sans-serif; }}
                .container {{ max-width: 600px; margin: 0 auto; padding: 20px; }}
                .header {{ background: #8f8eb7; color: white; padding: 15px; border-radius: 10px; }}
                .info {{ margin: 20px 0; padding: 15px; border: 1px solid #ddd; border-radius: 10px; }}
                .urgencia-alta {{ color: #e74c3c; font-weight: bold; }}
                .urgencia-media {{ color: #f39c12; font-weight: bold; }}
                .urgencia-baixa {{ color: #27ae60; font-weight: bold; }}
                .terapeuta-info {{ background: #e8f4fd; padding: 10px; border-radius: 8px; margin-top: 10px; }}
                .footer {{ margin-top: 20px; color: #888; font-size: 12px; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h2>🆘 SOS Emocional - Nova Ficha de Atendimento</h2>
                </div>
                
                <div class="info">
                    <h3>📋 Dados do Paciente</h3>
                    <p><strong>Nome:</strong> {ficha[2]}</p>
                    <p><strong>Email:</strong> {ficha[3]}</p>
                    <p><strong>Telefone:</strong> {ficha[4]}</p>
                    <p><strong>Horário preferido:</strong> {horario_legivel}</p>
                    <p><strong>Duração da sessão:</strong> {ficha[11]} minutos</p>
                    <p><strong>Plano do usuário:</strong> {plano_usuario.upper()}</p>
                </div>
                
                <div class="info">
                    <h3>⚠️ Nível de Urgência</h3>
                    <p><strong>Urgência:</strong> <span class="urgencia-{ficha[6].lower()}">{ficha[6]}</span></p>
                </div>
                
                <div class="info">
                    <h3>💬 Resumo do Motivo</h3>
                    <div style="background: #f9f9f9; padding: 15px; border-radius: 8px;">{ficha[7]}</div>
                </div>
                
                <div class="info">
                    <h3>📊 Status</h3>
                    <p><strong>Status atual:</strong> {ficha[9]}</p>
                    <p><strong>Data de criação:</strong> {ficha[8]}</p>
                </div>
                
                <div class="terapeuta-info">
                    <h3>📞 Contato do Terapeuta</h3>
                    <p><strong>Leonardo Santos</strong></p>
                    <p><strong>WhatsApp:</strong> <a href="https://wa.me/5551983221515">{TERAPEUTA_TELEFONE}</a></p>
                    <p><strong>Email:</strong> <a href="mailto:{TERAPEUTA_EMAIL}">{TERAPEUTA_EMAIL}</a></p>
                </div>
                
                <div class="footer">
                    <p>🔗 <a href="{BASE_URL}/admin">Acessar painel de administração</a></p>
                    <p>📧 Entre em contato pelo WhatsApp ou email para agendar.</p>
                </div>
            </div>
        </body>
        </html>
        """
        
        mensagem.attach(MIMEText(corpo, 'html'))
        
        server = smtplib.SMTP(SMTP_SERVER, SMTP_PORT)
        server.starttls()
        server.login(SMTP_EMAIL, SMTP_PASSWORD)
        server.send_message(mensagem)
        server.quit()
        
        return True
    except Exception as e:
        logging.error(f"Erro ao enviar email: {e}")
        return False

def criar_sessao_stripe(usuario_id, plano, valor):
    try:
        if not stripe.api_key or stripe.api_key == 'sk_test_...':
            logging.error("Stripe não configurado")
            return None
            
        precos = {'mensal': 3990, 'anual': 39990}
        session = stripe.checkout.Session.create(
            payment_method_types=['card'],
            line_items=[{
                'price_data': {
                    'currency': 'brl',
                    'product_data': {
                        'name': f'Plano {plano.capitalize()} - SOS Emocional',
                        'description': f'Acesso ao plano {plano} por 30 dias'
                    },
                    'unit_amount': precos.get(plano, 3990),
                },
                'quantity': 1,
            }],
            mode='payment',
            success_url=f'{BASE_URL}/pagamento_sucesso?session_id={{CHECKOUT_SESSION_ID}}',
            cancel_url=f'{BASE_URL}/pagamento_cancelado',
        )
        
        conn = sqlite3.connect('database.db')
        c = conn.cursor()
        c.execute("""INSERT INTO pagamentos 
                     (usuario_id, valor, plano, stripe_session_id, status, data_pagamento) 
                     VALUES (?, ?, ?, ?, ?, ?)""",
                  (usuario_id, f'R$ {precos[plano]/100:.2f}', plano, session.id, 'pending', 
                   datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()
        conn.close()
        return session.url
    except Exception as e:
        logging.error(f"Erro Stripe: {e}")
        return None

# ── ROTAS DO SITE ──

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def login():
    if request.method == 'POST':
        email = request.form.get('email', '').strip()
        senha = request.form.get('senha', '')
        
        if not email or not senha:
            return render_template('login.html', erro="Preencha todos os campos.")
        
        if not validar_email(email):
            return render_template('login.html', erro="Email inválido.")
        
        conn = sqlite3.connect('database.db')
        c = conn.cursor()
        c.execute("SELECT id, nome, email, senha, plano, is_admin FROM usuarios WHERE email = ?", (email,))
        user = c.fetchone()
        conn.close()
        
        if user:
            # Verificar se a senha está em bytes ou string
            senha_hash = user[3]
            
            # Se for string, converter para bytes
            if isinstance(senha_hash, str):
                senha_hash = senha_hash.encode('utf-8')
            
            try:
                if bcrypt.checkpw(senha.encode('utf-8'), senha_hash):
                    session.permanent = True
                    session['user_id'] = user[0]
                    session['nome'] = user[1]
                    session['email'] = user[2]
                    session['plano'] = user[4]
                    session['is_admin'] = bool(user[5])
                    return redirect(url_for('dashboard'))
                else:
                    return render_template('login.html', erro="Email ou senha incorretos.")
            except ValueError as e:
                logging.error(f"Erro ao verificar senha: {e}")
                return render_template('login.html', erro="Erro ao verificar senha. Entre em contato com o suporte.")
        else:
            return render_template('login.html', erro="Email ou senha incorretos.")
    
    return render_template('login.html')

@app.route('/signup', methods=['GET', 'POST'])
@limiter.limit("3 per minute")
def signup():
    if request.method == 'POST':
        nome = request.form.get('nome', '').strip()
        email = request.form.get('email', '').strip()
        senha = request.form.get('senha', '')
        
        if not nome or not email or not senha:
            return render_template('signup.html', erro="Preencha todos os campos.")
        
        if len(senha) < 6:
            return render_template('signup.html', erro="A senha deve ter no mínimo 6 caracteres.")
        
        if not validar_email(email):
            return render_template('signup.html', erro="Email inválido.")
        
        # Gerar hash da senha e armazenar como string
        senha_hash = bcrypt.hashpw(senha.encode('utf-8'), bcrypt.gensalt())
        senha_hash_str = senha_hash.decode('utf-8')
        
        plano = 'gratuito'
        data_cadastro = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        conn = sqlite3.connect('database.db')
        c = conn.cursor()
        try:
            c.execute("INSERT INTO usuarios (nome, email, senha, plano, data_cadastro, is_admin) VALUES (?, ?, ?, ?, ?, ?)", 
                      (nome, email, senha_hash_str, plano, data_cadastro, 0))
            conn.commit()
        except sqlite3.IntegrityError:
            conn.close()
            return render_template('signup.html', erro="Email já cadastrado. Faça login.")
        conn.close()
        return redirect(url_for('login'))
    
    return render_template('signup.html')

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("""SELECT id, nome_completo, nivel_urgencia, data_criacao, status, duracao_minutos 
                 FROM fichas_atendimento 
                 WHERE usuario_id = ? 
                 ORDER BY data_criacao DESC LIMIT 10""", (session['user_id'],))
    fichas = c.fetchall()
    c.execute("""SELECT f.ficha_id, f.avaliacao, f.comentario, f.data_feedback, fa.nome_completo
                 FROM feedbacks f
                 JOIN fichas_atendimento fa ON f.ficha_id = fa.id
                 WHERE f.usuario_id = ?
                 ORDER BY f.data_feedback DESC""", (session['user_id'],))
    feedbacks = c.fetchall()
    conn.close()
    return render_template('dashboard.html', nome=session['nome'], plano=session['plano'], fichas=fichas, feedbacks=feedbacks)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))

# ── ROTA DE DEBUG PARA VERIFICAR USUÁRIOS ──
@app.route('/debug_users')
def debug_users():
    if not session.get('is_admin'):
        return jsonify({"status": "erro", "msg": "Acesso negado"}), 401
    
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("SELECT id, nome, email, senha, is_admin FROM usuarios")
    users = c.fetchall()
    conn.close()
    
    debug_info = []
    for user in users:
        debug_info.append({
            'id': user[0],
            'nome': user[1],
            'email': user[2],
            'senha_tipo': type(user[3]).__name__,
            'senha_comprimento': len(user[3]) if user[3] else 0,
            'senha_hash_valida': user[3].startswith('$2b$') if isinstance(user[3], str) else False,
            'is_admin': bool(user[4])
        })
    return jsonify(debug_info)

# ── ROTA PARA EXECUTAR MIGRAÇÃO ──
@app.route('/migrar_senhas')
def migrar_senhas_route():
    if not session.get('is_admin'):
        return jsonify({"status": "erro", "msg": "Acesso negado"}), 401
    
    try:
        migrar_senhas()
        return jsonify({"status": "sucesso", "msg": "Senhas migradas com sucesso!"})
    except Exception as e:
        return jsonify({"status": "erro", "msg": str(e)}), 500

# ── ROTAS DE ADMINISTRAÇÃO ──

@app.route('/admin')
def admin_panel():
    if not session.get('is_admin'):
        return redirect(url_for('login'))
    
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("""SELECT f.id, f.nome_completo, f.email, f.telefone, f.horario_preferido, 
                        f.resumo_motivo, f.nivel_urgencia, f.data_criacao, f.status, u.nome as usuario_nome,
                        f.duracao_minutos
                 FROM fichas_atendimento f
                 JOIN usuarios u ON f.usuario_id = u.id
                 ORDER BY CASE f.nivel_urgencia 
                          WHEN 'ALTA' THEN 1 
                          WHEN 'MEDIA' THEN 2 
                          WHEN 'BAIXA' THEN 3 
                          END, f.data_criacao DESC""")
    fichas = c.fetchall()
    c.execute("SELECT COUNT(*) FROM fichas_atendimento")
    total_fichas = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM fichas_atendimento WHERE nivel_urgencia = 'ALTA'")
    alta_count = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM fichas_atendimento WHERE nivel_urgencia = 'MEDIA'")
    media_count = c.fetchone()[0]
    c.execute("SELECT AVG(avaliacao) FROM feedbacks")
    media_avaliacao = c.fetchone()[0]
    if media_avaliacao:
        media_avaliacao = round(media_avaliacao, 1)
    conn.close()
    return render_template('admin.html', fichas=fichas, total_fichas=total_fichas,
                          alta_count=alta_count, media_count=media_count,
                          media_avaliacao=media_avaliacao)

@app.route('/admin/ficha/<int:ficha_id>/status', methods=['POST'])
def atualizar_status_ficha(ficha_id):
    if not session.get('is_admin'):
        return jsonify({"status": "erro", "msg": "Acesso negado"}), 401
    
    novo_status = request.json.get('status')
    
    if novo_status not in STATUS_VALIDOS:
        return jsonify({"status": "erro", "msg": "Status inválido"}), 400
    
    terapeuta = session.get('nome', 'Terapeuta')
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("""UPDATE fichas_atendimento SET status = ?, terapeuta_responsavel = ? WHERE id = ?""", 
              (novo_status, terapeuta, ficha_id))
    conn.commit()
    conn.close()
    return jsonify({"status": "sucesso", "msg": f"Status atualizado para: {novo_status}"})

@app.route('/admin/ficha/<int:ficha_id>')
def detalhes_ficha(ficha_id):
    if not session.get('is_admin'):
        return redirect(url_for('login'))
    
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("""SELECT f.*, u.nome as usuario_nome, u.email as usuario_email 
                 FROM fichas_atendimento f
                 JOIN usuarios u ON f.usuario_id = u.id
                 WHERE f.id = ?""", (ficha_id,))
    ficha = c.fetchone()
    c.execute("""SELECT avaliacao, comentario, data_feedback FROM feedbacks WHERE ficha_id = ?""", (ficha_id,))
    feedback = c.fetchone()
    conn.close()
    if not ficha:
        return "Ficha não encontrada", 404
    return render_template('detalhes_ficha.html', ficha=ficha, feedback=feedback)

# ── ROTAS DE FICHA ──

@app.route('/ficha_consulta')
def ficha_consulta():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    return render_template('ficha_consulta.html', plano=session.get('plano', 'gratuito'))

@app.route('/api/enviar_ficha', methods=['POST'])
@limiter.limit("3 per hour")
def enviar_ficha():
    if 'user_id' not in session:
        return jsonify({"status": "erro", "msg": "Faça login primeiro"}), 401
    
    nome_completo = request.form.get('nome_completo', '').strip()
    email = request.form.get('email', '').strip()
    telefone = request.form.get('telefone', '').strip()
    horario = request.form.get('horario_atendimento', '')
    resumo = request.form.get('resumo_motivo', '').strip()
    
    if not nome_completo or not email or not telefone or not resumo:
        return jsonify({"status": "erro", "msg": "Preencha todos os campos obrigatórios"}), 400
    
    if not validar_email(email):
        return jsonify({"status": "erro", "msg": "Email inválido"}), 400
    
    if not validar_horario_atendimento(horario):
        return jsonify({"status": "erro", "msg": "Horário inválido. Escolha entre 17:00 e 22:00"}), 400
    
    if len(resumo) > 800:
        return jsonify({"status": "erro", "msg": "Resumo excede 800 caracteres"}), 400
    
    nivel_urgencia = analisar_urgencia(resumo)
    plano_usuario = session.get('plano', 'gratuito')
    duracao_minutos = 50
    
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("""INSERT INTO fichas_atendimento 
                 (usuario_id, nome_completo, email, telefone, horario_preferido, resumo_motivo, 
                  nivel_urgencia, data_criacao, status, duracao_minutos) 
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
              (session['user_id'], nome_completo, email, telefone, horario, resumo, 
               nivel_urgencia, datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), 
               'pendente', duracao_minutos))
    ficha_id = c.lastrowid
    conn.commit()
    c.execute("SELECT * FROM fichas_atendimento WHERE id = ?", (ficha_id,))
    ficha = c.fetchone()
    conn.close()
    
    if ficha:
        enviar_email_terapeuta(ficha, plano_usuario)
    
    return jsonify({
        "status": "sucesso", 
        "msg": "Ficha enviada!",
        "urgencia": nivel_urgencia,
        "duracao": duracao_minutos,
        "plano": plano_usuario
    })

# ── ROTAS DE FEEDBACK ──

@app.route('/api/enviar_feedback', methods=['POST'])
def enviar_feedback():
    if 'user_id' not in session:
        return jsonify({"status": "erro", "msg": "Faça login primeiro"}), 401
    
    data = request.json
    ficha_id = data.get('ficha_id')
    avaliacao = data.get('avaliacao')
    comentario = data.get('comentario', '').strip()
    
    if not ficha_id or not avaliacao:
        return jsonify({"status": "erro", "msg": "Dados incompletos"}), 400
    
    try:
        avaliacao = int(avaliacao)
        if not (1 <= avaliacao <= 5):
            return jsonify({"status": "erro", "msg": "Avaliação deve ser entre 1 e 5"}), 400
    except ValueError:
        return jsonify({"status": "erro", "msg": "Avaliação inválida"}), 400
    
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("""INSERT INTO feedbacks 
                 (usuario_id, ficha_id, avaliacao, comentario, data_feedback) 
                 VALUES (?, ?, ?, ?, ?)""",
              (session['user_id'], ficha_id, avaliacao, comentario,
               datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    conn.commit()
    conn.close()
    return jsonify({"status": "sucesso", "msg": "Feedback enviado com sucesso!"})

# ── ROTAS DE PLANOS ──

@app.route('/planos')
def planos():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    return render_template('plano.html')

@app.route('/api/criar_pagamento', methods=['POST'])
def criar_pagamento():
    if 'user_id' not in session:
        return jsonify({"status": "erro", "msg": "Não logado"}), 401
    
    plano = request.json.get('plano')
    if plano not in ['mensal', 'anual']:
        return jsonify({"status": "erro", "msg": "Plano inválido"}), 400
    
    url_pagamento = criar_sessao_stripe(session['user_id'], plano, 3990 if plano == 'mensal' else 39990)
    if url_pagamento:
        return jsonify({"status": "sucesso", "url": url_pagamento})
    else:
        return jsonify({"status": "erro", "msg": "Erro ao processar pagamento"}), 500

@app.route('/pagamento_sucesso')
def pagamento_sucesso():
    session_id = request.args.get('session_id')
    try:
        stripe_session = stripe.checkout.Session.retrieve(session_id)
        if stripe_session.payment_status == 'paid':
            conn = sqlite3.connect('database.db')
            c = conn.cursor()
            c.execute("UPDATE pagamentos SET status = 'completed' WHERE stripe_session_id = ?", (session_id,))
            c.execute("SELECT usuario_id, plano FROM pagamentos WHERE stripe_session_id = ?", (session_id,))
            pagamento = c.fetchone()
            if pagamento:
                c.execute("UPDATE usuarios SET plano = ? WHERE id = ?", (pagamento[1], pagamento[0]))
                session['plano'] = pagamento[1]
            conn.commit()
            conn.close()
            flash('Pagamento realizado com sucesso! Seu plano foi ativado.', 'success')
        else:
            flash('Pagamento pendente ou não concluído.', 'warning')
    except Exception as e:
        logging.error(f"Erro ao verificar pagamento: {e}")
        flash(f'Erro ao verificar pagamento. Entre em contato com o suporte.', 'danger')
    return redirect(url_for('dashboard'))

@app.route('/pagamento_cancelado')
def pagamento_cancelado():
    flash('Pagamento cancelado. Você pode tentar novamente.', 'info')
    return redirect(url_for('planos'))

# ── ROTA TERMOS ──

@app.route('/termos')
def termos():
    return render_template('termos.html')

# ── INÍCIO ──

if __name__ == '__main__':
    # Verificar se as variáveis essenciais estão configuradas
    if not os.getenv('SECRET_KEY'):
        logging.warning("⚠️ SECRET_KEY não configurada! Gerando uma temporária...")
        os.environ['SECRET_KEY'] = secrets.token_hex(32)
    
    app.run(debug=False, host='0.0.0.0', port=5000)