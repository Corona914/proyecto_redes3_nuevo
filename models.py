from flask_sqlalchemy import SQLAlchemy
from datetime import datetime

db = SQLAlchemy()

class Router(db.Model):
    __tablename__ = 'router'
    id = db.Column(db.Integer, primary_key=True)
    hostname = db.Column(db.String(80), unique=True, nullable=False)
    ip_admin = db.Column(db.String(40), unique=True, nullable=False)
    ip_loopback = db.Column(db.String(40), unique=True)
    rol = db.Column(db.String(50))
    sistema_operativo = db.Column(db.String(100))
    empresa = db.Column(db.String(100))
    
    interfaces = db.relationship('Interface', backref='router', lazy=True, cascade="all, delete-orphan")

    def to_json(self):
        return {
            "hostname": self.hostname,
            "ip_administrativa": self.ip_admin,
            "ip_loopback": self.ip_loopback,
            "rol": self.rol,
            "sistema_operativo": self.sistema_operativo,
            "empresa": self.empresa,
        }

class Interface(db.Model):
    __tablename__ = 'interface'
    id = db.Column(db.Integer, primary_key=True)
    nombre = db.Column(db.String(80), nullable=False) 
    tipo = db.Column(db.String(80))
    ip_address = db.Column(db.String(40))
    mascara_subred = db.Column(db.String(40))
    estado = db.Column(db.String(20))
    
    router_id = db.Column(db.Integer, db.ForeignKey('router.id'), nullable=False)
    
    # Relación con los logs de octetos y traps
    octetos_logs = db.relationship('OctetosLog', backref='interface', lazy=True, cascade="all, delete-orphan")
    trap_logs = db.relationship('TrapLog', backref='interface', lazy=True, cascade="all, delete-orphan")

    def to_json(self):
        return {
            "nombre": self.nombre,
            "tipo": self.tipo,
            "ip": self.ip_address,
            "mascara_subred": self.mascara_subred,
            "estado": self.estado,
        }

# --- NUEVAS TABLAS PARA MONITOREO ---

class OctetosLog(db.Model):
    """Guarda el historial de tráfico de entrada."""
    id = db.Column(db.Integer, primary_key=True)
    interface_id = db.Column(db.Integer, db.ForeignKey('interface.id'), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.now)
    octetos_in = db.Column(db.BigInteger) # Contador de bytes de entrada

class TrapLog(db.Model):
    """Guarda el historial de eventos LinkUp/LinkDown."""
    id = db.Column(db.Integer, primary_key=True)
    interface_id = db.Column(db.Integer, db.ForeignKey('interface.id'), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.now)
    tipo_evento = db.Column(db.String(20)) # "LinkUp" o "LinkDown"