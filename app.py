import matplotlib
matplotlib.use('Agg') # Configuración necesaria para servidores (evita errores de interfaz gráfica)
import matplotlib.pyplot as plt
import io
from flask import Flask, jsonify, request, send_file
from models import db, Router, Interface, OctetosLog, TrapLog # ¡Asegúrate de haber actualizado models.py!
from netmiko import ConnectHandler # Para SSH
from apscheduler.schedulers.background import BackgroundScheduler # Para el "demonio"
import atexit # Para apagar el scheduler limpiamente
from sqlalchemy import func 
from pysnmp.hlapi import * # Para SNMP
from datetime import datetime

# --- Configuración de la App ---
app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///network_topology.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['JSON_SORT_KEYS'] = False # Para mantener el orden de los JSON

db.init_app(app)

# --- Configuración del "Demonio" (Scheduler) ---
scheduler = BackgroundScheduler()
scheduler.start()
atexit.register(lambda: scheduler.shutdown())

# --- Constantes Globales ---
SNMP_COMMUNITY = 'public' # Comunidad SNMP (debe coincidir con la config de tus routers)
SNMP_PORT = 161

# --- ¡CONSTANTE GLOBAL DE ROUTERS! ---
ALL_ROUTERS = [
    {
        'device_type': 'cisco_ios',
        'host': '192.168.100.1',     # IP Admin Edge (Req. 7)
        'username': 'admin',        
        'password': 'admin',        
        'rol': 'Edge',               # (Req. 6)
        'ip_loopback': '192.168.50.1' 
    },
    {
        'device_type': 'cisco_ios',
        'host': '192.168.100.2',     # IP Admin R1 (Req. 7)
        'username': 'admin',
        'password': 'admin',
        'rol': 'Nucleo',             # (Req. 6)
        'ip_loopback': '192.168.50.2'
    },
    {
        'device_type': 'cisco_ios',
        'host': '192.168.100.3',     # IP Admin R2 (Req. 7)
        'username': 'admin',
        'password': 'admin',
        'rol': 'Nucleo',             # (Req. 6)
        'ip_loopback': '192.168.50.3'
    },
    {
        # ¡INCLUSO SI ESTOS SON DIFERENTES, EL PARSEO MANUAL FUNCIONARÁ!
        'device_type': 'cisco_ios', # Mantenemos 'cisco_ios' por ahora
        'host': '192.168.100.4',     # IP Admin TOR-1 (Req. 7)
        'username': 'admin',
        'password': 'admin',
        'rol': 'Hoja',               # (Req. 6)
        'ip_loopback': '192.168.50.4'
    },
    {
        'device_type': 'cisco_ios',
        'host': '192.168.100.5',     # IP Admin TOR-2 (Req. 7)
        'username': 'admin',
        'password': 'admin',
        'rol': 'Hoja',               # (Req. 6)
        'ip_loopback': '192.168.50.5'
    }
]

# --- Funciones Helper Generales ---

def format_interface_name(name):
    """
    Cumple el Requisito #4.
    Convierte nombres de interfaz largos (ej. 'FastEthernet1/0') en cortos (ej. 'f1_0').
    """
    if not name:
        return ""
    name = name.lower()
    name = name.replace("fastethernet", "f")
    name = name.replace("gigabitethernet", "g")
    name = name.replace("ethernet", "e")
    name = name.replace("/", "_")
    return name

def get_router_config(hostname):
    """
    Encuentra la configuración de conexión de un router por su hostname (ignora mayúsculas).
    """
    hostname_lower = hostname.lower()
    # Primero, intenta encontrarlo por el 'hostname' real si la DB está poblada
    with app.app_context():
        router_db = Router.query.filter(func.lower(Router.hostname) == hostname_lower).first()
        if router_db:
            # Si lo encontramos en la DB, buscamos su config en la lista por IP
            for config in ALL_ROUTERS:
                if config['host'] == router_db.ip_admin:
                    return config, router_db.hostname # Devuelve config y nombre real
    
    # Si no, busca por Rol (ej. 'edge') en la lista estática
    for config in ALL_ROUTERS:
        if config['rol'].lower() == hostname_lower:
             return config, config['rol']
    
    return None, None

# --- Funciones Helper SNMP y Monitoreo ---

def get_snmp_octets(ip_address, community, interface_index):
    """Consulta SNMP para obtener ifInOctets de una interfaz específica."""
    # OID base para ifInOctets es 1.3.6.1.2.1.2.2.1.10
    oid = f'1.3.6.1.2.1.2.2.1.10.{interface_index}'
    
    iterator = getCmd(
        SnmpEngine(),
        CommunityData(community),
        UdpTransportTarget((ip_address, SNMP_PORT), timeout=1.0, retries=1),
        ContextData(),
        ObjectType(ObjectIdentity(oid))
    )

    errorIndication, errorStatus, errorIndex, varBinds = next(iterator)

    if errorIndication or errorStatus:
        print(f"Error SNMP en {ip_address}: {errorIndication or errorStatus}")
        return None
    else:
        return int(varBinds[0][1])

def monitor_job(interface_id, interface_name, interface_index, ip_admin):
    """Esta función es ejecutada por el Scheduler en segundo plano."""
    with app.app_context():
        # print(f"Monitoreando {ip_admin} - {interface_name}...") # Descomentar para debug
        
        octetos = get_snmp_octets(ip_admin, SNMP_COMMUNITY, interface_index)
        
        if octetos is not None:
            log = OctetosLog(interface_id=interface_id, octetos_in=octetos)
            db.session.add(log)
            db.session.commit()
            # print(f"Guardado: {octetos} bytes") 

# --- Lógica de Descubrimiento de Red ---
def discover_network():
    """
    Función para descubrir la topología.
    Se conecta a una LISTA de routers y guarda sus datos en la DB.
    """
    print("Iniciando descubrimiento de red para TODOS los routers...")
    
    with app.app_context():
        print("Limpiando base de datos anterior...")
        Interface.query.delete()
        Router.query.delete()
        db.session.commit() # Aplicar el borrado
        print("Base de datos limpiada.")

        for router_config in ALL_ROUTERS:
            device = {
                'device_type': router_config['device_type'],
                'host': router_config['host'],
                'username': router_config['username'],
                'password': router_config['password'],
            }
            host = device['host']
            print(f"--- Intentando conectar a {host} ---")
            
            try:
                with ConnectHandler(**device) as net_connect:
                    print(f"Conectado a {host}")
                    
                    # --- PARSEO MANUAL (Robusto para versiones viejas) ---
                    output_ver_raw = net_connect.send_command('show version')
                    if not output_ver_raw:
                        print(f"Error: No se pudo obtener 'show version' en {host}")
                        continue
                    
                    os_version = "Desconocida"
                    empresa = "Desconocida"

                    for line in output_ver_raw.splitlines():
                        if "Cisco IOS Software" in line:
                            try:
                                os_version = line.split(',')[1].strip()
                            except Exception:
                                os_version = "Error parseo OS"
                        if "System image file is" in line:
                            try:
                                empresa = line.split('"')[1]
                            except Exception:
                                empresa = "Error parseo img"
                    
                    hostname = net_connect.find_prompt().replace("#", "").replace(">", "")
                    
                    new_router = Router(
                        hostname=hostname,
                        ip_admin=router_config['host'],
                        ip_loopback=router_config['ip_loopback'], 
                        rol=router_config['rol'],
                        sistema_operativo=os_version,
                        empresa=empresa
                    )
                    db.session.add(new_router)
                    print(f"Router '{hostname}' añadido a la sesión.")
                    
                    # Obtener interfaces
                    output_int_raw = net_connect.send_command('show ip interface brief')
                    if not output_int_raw:
                         print(f"Error: 'show ip int brief' no devolvió nada en {host}")
                         continue 

                    lines = output_int_raw.splitlines()
                    print(f"Parseando interfaces de '{hostname}'...")
                    
                    for line in lines:
                        line = line.strip()
                        if not line or line.lower().startswith('interface'):
                            continue
                        
                        parts = line.split()
                        if len(parts) < 5:
                            continue

                        iface_name = parts[0]
                        ip_addr = parts[1]
                        status = parts[4] # Columna 'Status'

                        try:
                            show_int = net_connect.send_command(f'show interfaces {iface_name}')
                            iface_type = "Desconocido"
                            for sub_line in show_int.splitlines():
                                if "Hardware is" in sub_line:
                                    iface_type = sub_line.split(',')[0].split('is ')[-1]
                                    break
                        except Exception:
                            iface_type = "Error"

                        new_interface = Interface(
                            nombre=iface_name,
                            ip_address=ip_addr,
                            estado=status,
                            tipo=iface_type,
                            mascara_subred='Desconocida',
                            router=new_router 
                        )
                        db.session.add(new_interface)
                    
                    print(f"Interfaces de '{hostname}' añadidas a la sesión.")

            except Exception as e:
                print(f"Error fatal al conectar o procesar {host}: {e}")
        
        try:
            db.session.commit()
            print("\n¡Éxito! Todos los routers alcanzables guardados en la DB.")
        except Exception as e:
            print(f"\nError al hacer commit a la DB: {e}")
            db.session.rollback()


# --- Comando para crear la base de datos ---
@app.cli.command('init-db')
def init_db_command():
    """Limpia la DB existente y crea nuevas tablas."""
    db.drop_all() # Borra todo
    db.create_all() # Crea las tablas basadas en los modelos
    print('Base de datos inicializada.')

# --- Rutas de la API (Endpoints) ---

@app.route("/")
def hello():
    return "¡API de Administración de Red v2.0 Lista!"

# --- Endpoints de Topología ---
@app.route("/topologia", methods=['POST'])
def trigger_discovery():
    scheduler.add_job(func=discover_network, id='manual_discover', replace_existing=True)
    return jsonify({"mensaje": "Descubrimiento de red inmediato iniciado."}), 202

@app.route("/topologia", methods=['PUT'])
def start_daemon():
    scheduler.add_job(
        func=discover_network,
        trigger="interval",
        minutes=5,
        id='discover_job', 
        replace_existing=True
    )
    print("Demonio de descubrimiento activado (cada 5 min).")
    return jsonify({"mensaje": "Demonio de descubrimiento activado. Explorando cada 5 minutos."})

@app.route("/topologia", methods=['DELETE'])
def stop_daemon():
    try:
        scheduler.remove_job('discover_job')
        print("Demonio de descubrimiento detenido.")
        return jsonify({"mensaje": "Demonio de descubrimiento detenido."})
    except Exception as e:
        print(f"Error al detener el demonio: {e}")
        return jsonify({"error": "No se pudo detener el demonio o no estaba corriendo."}), 404

# --- Endpoints de Enrutadores (GET) ---
@app.route("/routers", methods=['GET'])
def get_all_routers():
    try:
        routers = Router.query.all()
        routers_json = []
        for router in routers:
            router_data = router.to_json()
            router_data['ligas_interfaces'] = f"/routers/{router.hostname}/interfaces"
            routers_json.append(router_data)
        return jsonify(routers_json)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/routers/<string:hostname>", methods=['GET'])
def get_router_by_hostname(hostname):
    try:
        router = Router.query.filter(func.lower(Router.hostname) == func.lower(hostname)).first()
        
        if not router:
            return jsonify({"error": "Router no encontrado"}), 404
        
        router_data = router.to_json()
        router_data['ligas_interfaces'] = f"/routers/{hostname}/interfaces"
        return jsonify(router_data)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/routers/<string:hostname>/interfaces", methods=['GET'])
def get_interfaces_by_router(hostname):
    try:
        router = Router.query.filter(func.lower(Router.hostname) == func.lower(hostname)).first()
        
        if not router:
            return jsonify({"error": "Router no encontrado"}), 404
        
        interfaces_json = []
        for iface in router.interfaces:
            iface_data = {
                "nombre": format_interface_name(iface.nombre), 
                "tipo": iface.tipo,
                "estado": iface.estado,
                "ip": iface.ip_address,
                "mascara_subred": iface.mascara_subred,
                "liga_router_vecino": None 
            }
            interfaces_json.append(iface_data)
            
        return jsonify(interfaces_json)

    except Exception as e:
        return jsonify({"error": str(e)}), 500

# --- CRUD DE USUARIOS (Global) ---

@app.route("/usuarios", methods=['POST'])
def create_global_user():
    data = request.get_json()
    if not data or 'username' not in data or 'password' not in data:
        return jsonify({"error": "Faltan 'username' y 'password' en el JSON."}), 400
    
    username = data['username']
    password = data['password']
    privilege = data.get('privilege', 15) 
    
    cmds = [f'username {username} privilege {privilege} secret {password}']
    
    results = {"username": username, "privilege": privilege, "status": "creado", "dispositivos": []}
    
    for config in ALL_ROUTERS:
        device = {
            'device_type': config['device_type'],
            'host': config['host'],
            'username': config['username'],
            'password': config['password'],
        }
        try:
            with ConnectHandler(**device) as net_connect:
                net_connect.send_config_set(cmds)
                hostname = net_connect.find_prompt().replace("#", "")
                results["dispositivos"].append({"hostname": hostname, "status": "exito"})
        except Exception as e:
            results["dispositivos"].append({"ip": config['host'], "status": "fallo", "error": str(e)})

    return jsonify(results), 201

@app.route("/usuarios", methods=['DELETE'])
def delete_global_user():
    data = request.get_json()
    if not data or 'username' not in data:
        return jsonify({"error": "Falta 'username' en el JSON."}), 400
        
    username = data['username']
    cmds = [f'no username {username}']
    results = {"username": username, "status": "eliminado", "dispositivos": []}

    for config in ALL_ROUTERS:
        device = {
            'device_type': config['device_type'],
            'host': config['host'],
            'username': config['username'],
            'password': config['password'],
        }
        try:
            with ConnectHandler(**device) as net_connect:
                net_connect.send_config_set(cmds)
                hostname = net_connect.find_prompt().replace("#", "")
                results["dispositivos"].append({"hostname": hostname, "status": "exito"})
        except Exception as e:
            results["dispositivos"].append({"ip": config['host'], "status": "fallo", "error": str(e)})

    return jsonify(results)

# --- CRUD DE USUARIOS (Por Dispositivo) ---

@app.route("/routers/<string:hostname>/usuarios/", methods=['GET'])
def get_device_users(hostname):
    config, real_hostname = get_router_config(hostname)
    
    if not config:
        return jsonify({"error": f"Router con nombre '{hostname}' no encontrado."}), 404

    device = {
        'device_type': config['device_type'],
        'host': config['host'],
        'username': config['username'],
        'password': config['password'],
    }
    
    users_list = []
    try:
        with ConnectHandler(**device) as net_connect:
            output = net_connect.send_command('show running-config | include username')
            
            for line in output.splitlines():
                if not line.startswith('username'):
                    continue
                
                parts = line.split()
                user = {"username": parts[1], "permisos": 1} # Permiso 1 por defecto
                
                try:
                    priv_index = parts.index('privilege')
                    user["permisos"] = int(parts[priv_index + 1])
                except (ValueError, IndexError):
                    pass # Se queda con permiso 1
                
                users_list.append(user)
                
    except Exception as e:
         return jsonify({"error": f"Error conectando o leyendo {real_hostname}: {str(e)}"}), 500

    return jsonify(users_list)


@app.route("/routers/<string:hostname>/usuarios/", methods=['POST', 'PUT'])
def create_or_update_device_user(hostname):
    config, real_hostname = get_router_config(hostname)
    if not config:
        return jsonify({"error": f"Router con nombre '{hostname}' no encontrado."}), 404

    data = request.get_json()
    if not data or 'username' not in data or 'password' not in data:
        return jsonify({"error": "Faltan 'username' y 'password' en el JSON."}), 400
    
    username = data['username']
    password = data['password']
    privilege = data.get('privilege', 15) 
    
    cmds = [f'username {username} privilege {privilege} secret {password}']
    
    device = {
        'device_type': config['device_type'],
        'host': config['host'],
        'username': config['username'],
        'password': config['password'],
    }
    
    try:
        with ConnectHandler(**device) as net_connect:
            net_connect.send_config_set(cmds)
            
        return jsonify({
            "username": username,
            "privilege": privilege,
            "status": "configurado",
            "dispositivo": real_hostname
        }), 201 
            
    except Exception as e:
         return jsonify({"error": f"Error conectando a {real_hostname}: {str(e)}"}), 500


@app.route("/routers/<string:hostname>/usuarios/", methods=['DELETE'])
def delete_device_user(hostname):
    config, real_hostname = get_router_config(hostname)
    if not config:
        return jsonify({"error": f"Router con nombre '{hostname}' no encontrado."}), 404

    data = request.get_json()
    if not data or 'username' not in data:
        return jsonify({"error": "Falta 'username' en el JSON."}), 400
        
    username = data['username']
    cmds = [f'no username {username}']

    device = {
        'device_type': config['device_type'],
        'host': config['host'],
        'username': config['username'],
        'password': config['password'],
    }

    try:
        with ConnectHandler(**device) as net_connect:
            net_connect.send_config_set(cmds)
            
        return jsonify({
            "username": username,
            "status": "eliminado",
            "dispositivo": real_hostname
        })
            
    except Exception as e:
         return jsonify({"error": f"Error conectando a {real_hostname}: {str(e)}"}), 500

# --- NUEVOS ENDPOINTS DE MONITOREO (OCTETOS, TRAPS, GRAFICAS) ---

@app.route("/routers/<string:hostname>/interfaces/<string:interfaz>/octetos/<int:tiempo>", methods=['POST'])
def start_monitoring(hostname, interfaz, tiempo):
    """Inicia monitoreo de octetos en una interfaz."""
    config, real_hostname = get_router_config(hostname)
    if not config: return jsonify({"error": "Router no encontrado"}), 404

    with app.app_context():
        router = Router.query.filter_by(hostname=real_hostname).first()
        if not router: return jsonify({"error": "Router no descubierto en DB. Ejecuta /topologia primero"}), 404
        
        target_iface = None
        for iface in router.interfaces:
            if format_interface_name(iface.nombre) == interfaz.lower():
                target_iface = iface
                break
        
        if not target_iface: return jsonify({"error": f"Interfaz {interfaz} no encontrada en {real_hostname}"}), 404

        # Intentar adivinar SNMP Index (esto debería ser real en producción)
        snmp_index = 1 
        try:
             # Simulación para GNS3/IOU donde los indices son predecibles
             if "0_0" in interfaz: snmp_index = 1
             elif "1_0" in interfaz: snmp_index = 3
             elif "1_1" in interfaz: snmp_index = 4
        except: pass

        job_id = f"mon_{real_hostname}_{interfaz}"
        
        # Programar el Job en background
        scheduler.add_job(
            func=monitor_job,
            trigger="interval",
            seconds=tiempo,
            id=job_id,
            args=[target_iface.id, target_iface.nombre, snmp_index, config['host']],
            replace_existing=True
        )

        return jsonify({
            "estado": "Monitoreo iniciado",
            "router": real_hostname,
            "interfaz": interfaz,
            "intervalo_segundos": tiempo,
            "job_id": job_id
        })

@app.route("/routers/<string:hostname>/interfaces/<string:interfaz>/octetos/<int:tiempo>", methods=['DELETE'])
def stop_monitoring(hostname, interfaz, tiempo):
    config, real_hostname = get_router_config(hostname)
    job_id = f"mon_{real_hostname}_{interfaz}"
    try:
        scheduler.remove_job(job_id)
        return jsonify({"estado": "Monitoreo detenido", "job_id": job_id})
    except Exception:
        return jsonify({"error": "El monitoreo no estaba activo"}), 404

@app.route("/routers/<string:hostname>/interfaces/<string:interfaz>/octetos/<int:tiempo>", methods=['GET'])
def get_monitoring_data(hostname, interfaz, tiempo):
    """Recuperar JSON de octetos almacenados."""
    config, real_hostname = get_router_config(hostname)
    router = Router.query.filter_by(hostname=real_hostname).first()
    
    target_iface = None
    for iface in router.interfaces:
        if format_interface_name(iface.nombre) == interfaz.lower():
            target_iface = iface
            break
    
    if not target_iface: return jsonify({"error": "Interfaz no encontrada"}), 404
    
    logs = OctetosLog.query.filter_by(interface_id=target_iface.id).order_by(OctetosLog.timestamp).all()
    data = [{"timestamp": log.timestamp, "octetos": log.octetos_in} for log in logs]
    return jsonify(data)

@app.route("/routers/<string:hostname>/interfaces/<string:interfaz>/estado", methods=['POST'])
def enable_traps(hostname, interfaz):
    """Activa Traps en la interfaz (SSH)."""
    config, real_hostname = get_router_config(hostname)
    if not config: return jsonify({"error": "Router no encontrado"}), 404
    
    # Necesitamos el nombre real (ej. FastEthernet1/0) para el comando CLI
    # Lo buscamos en la DB
    router = Router.query.filter_by(hostname=real_hostname).first()
    target_iface = None
    for iface in router.interfaces:
        if format_interface_name(iface.nombre) == interfaz.lower():
            target_iface = iface
            break
    
    if not target_iface: return jsonify({"error": "Interfaz no encontrada"}), 404

    cmds = [
        f"interface {target_iface.nombre}",
        "snmp trap link-status", 
        "exit",
        "snmp-server enable traps snmp linkdown linkup",
        # Ajusta esta IP a la de tu máquina API/Docker
        f"snmp-server host 192.168.100.100 version 2c public" 
    ]
    
    # Ejecutar comandos reales SSH
    device = {
        'device_type': config['device_type'],
        'host': config['host'],
        'username': config['username'],
        'password': config['password'],
    }
    try:
        with ConnectHandler(**device) as net_connect:
            net_connect.send_config_set(cmds)
    except Exception as e:
        return jsonify({"error": f"Fallo SSH al configurar traps: {str(e)}"}), 500

    # Registrar evento en DB para la gráfica
    with app.app_context():
        nuevo_trap = TrapLog(interface_id=target_iface.id, tipo_evento="TrapsActivados")
        db.session.add(nuevo_trap)
        db.session.commit()

    return jsonify({"estado": "Traps activados en interfaz", "comandos_ejecutados": cmds})

@app.route("/routers/<string:hostname>/interfaces/<string:interfaz>/grafica", methods=['GET'])
def get_interface_graph(hostname, interfaz):
    """Genera imagen PNG del monitoreo."""
    config, real_hostname = get_router_config(hostname)
    router = Router.query.filter_by(hostname=real_hostname).first()
    
    target_iface = None
    for iface in router.interfaces:
        if format_interface_name(iface.nombre) == interfaz.lower():
            target_iface = iface
            break
            
    if not target_iface: return jsonify({"error": "Interfaz no encontrada"}), 404

    logs = OctetosLog.query.filter_by(interface_id=target_iface.id).order_by(OctetosLog.timestamp).all()
    if not logs: return jsonify({"error": "No hay datos para graficar aún"}), 404

    timestamps = [log.timestamp for log in logs]
    values = [log.octetos_in for log in logs]

    # Calcular diferencia entre muestras (tráfico real)
    deltas = [0]
    for i in range(1, len(values)):
        diff = values[i] - values[i-1]
        if diff < 0: diff = 0 
        deltas.append(diff)

    plt.figure(figsize=(10, 5))
    plt.plot(timestamps, deltas, marker='o', linestyle='-', color='b', label='Tráfico (Bytes)')
    
    # Marcar traps
    traps = TrapLog.query.filter_by(interface_id=target_iface.id).all()
    for trap in traps:
        plt.axvline(x=trap.timestamp, color='r', linestyle='--', label=trap.tipo_evento)

    plt.title(f"Tráfico: {real_hostname} - {interfaz}")
    plt.xlabel("Tiempo")
    plt.ylabel("Bytes/intervalo")
    plt.grid(True)
    plt.gcf().autofmt_xdate()

    img = io.BytesIO()
    plt.savefig(img, format='png')
    img.seek(0)
    plt.close()

    return send_file(img, mimetype='image/png')


# --- Punto de entrada para ejecutar ---
if __name__ == '__main__':
    app.run(debug=True)