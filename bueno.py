from flask import Flask, jsonify, request
from models import db, Router, Interface
from netmiko import ConnectHandler # Para SSH
from apscheduler.schedulers.background import BackgroundScheduler # Para el "demonio"
import atexit # Para apagar el scheduler limpiamente
from sqlalchemy import func 

# --- Configuración de la App ---
app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///network_topology.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db.init_app(app)

app.config['JSON_SORT_KEYS'] = False

# --- Configuración del "Demonio" (Scheduler) ---
scheduler = BackgroundScheduler()
scheduler.start()
atexit.register(lambda: scheduler.shutdown())

# --- ¡CONSTANTE GLOBAL DE ROUTERS! ---
# (Refactorizado: Movido fuera de discover_network para ser reutilizado)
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
        'device_type': 'cisco_ios',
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

# --- Funciones Helper ---

def format_interface_name(name):
    """
    Cumple el Requisito #4.
    Convierte nombres de interfaz largos (ej. 'FastEthernet1/0')
    en el formato corto requerido (ej. 'f1_0').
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
            # Si lo encontramos en la DB, buscamos su config en la lista
            for config in ALL_ROUTERS:
                if config['host'] == router_db.ip_admin:
                    return config, router_db.hostname # Devuelve config y nombre real
    
    # Si no, es posible que el hostname sea uno de los roles (ej. 'edge')
    for config in ALL_ROUTERS:
        if config['rol'].lower() == hostname_lower:
             return config, config['rol']
    
    return None, None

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

        # ¡Refactorizado! Ahora usa la constante global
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
                    
                    output_ver = net_connect.send_command('show version', use_text_fsm=True)
                    if not output_ver:
                        print(f"Error: No se pudo parsear 'show version' en {host}")
                        continue 
                        
                    info_ver = output_ver[0]
                    hostname = info_ver['hostname'] # Ej: "EDGE"
                    os_version = info_ver['version']

                    new_router = Router(
                        hostname=hostname,
                        ip_admin=router_config['host'],
                        ip_loopback=router_config['ip_loopback'], 
                        rol=router_config['rol'],
                        sistema_operativo=os_version,
                        empresa=info_ver.get('system_image_file', 'Desconocida')
                    )
                    db.session.add(new_router)
                    print(f"Router '{hostname}' añadido a la sesión.")
                    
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
    return "¡API de Administración de Red en funcionamiento!"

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
        router_data['ligas_interfaces'] = f"/routers/{router.hostname}/interfaces"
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

# --- ¡¡NUEVOS ENDPOINTS: CRUD DE USUARIOS!! ---

@app.route("/usuarios", methods=['POST'])
def create_global_user():
    """
    (C)REATE: Crea un usuario en TODOS los routers.
    Recibe: {"username": "...", "password": "...", "privilege": 1-15}
    """
    data = request.get_json()
    if not data or 'username' not in data or 'password' not in data:
        return jsonify({"error": "Faltan 'username' y 'password' en el JSON."}), 400
    
    username = data['username']
    password = data['password']
    # .get() permite un valor por defecto si 'privilege' no se envía
    privilege = data.get('privilege', 15) 
    
    # Comandos de configuración de Cisco
    # (Usar 'secret' es mejor práctica que 'password')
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
                # (Obtenemos el hostname real para el reporte)
                hostname = net_connect.find_prompt().replace("#", "")
                results["dispositivos"].append({"hostname": hostname, "status": "exito"})
        except Exception as e:
            results["dispositivos"].append({"ip": config['host'], "status": "fallo", "error": str(e)})

    return jsonify(results), 201

@app.route("/usuarios", methods=['DELETE'])
def delete_global_user():
    """
    (D)ELETE: Elimina un usuario de TODOS los routers.
    Recibe: {"username": "..."}
    """
    data = request.get_json()
    if not data or 'username' not in data:
        return jsonify({"error": "Falta 'username' en el JSON."}), 400
        
    username = data['username']
    
    # Comando de configuración de Cisco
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

@app.route("/routers/<string:hostname>/usuarios/", methods=['GET'])
def get_device_users(hostname):
    """
    (R)EAD: Obtiene los usuarios de UN router específico.
    """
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
            # Comando para ver solo las líneas de 'username'
            output = net_connect.send_command('show running-config | include username')
            
            for line in output.splitlines():
                if not line.startswith('username'):
                    continue
                
                parts = line.split()
                user = {"username": parts[1], "permisos": 1} # Permiso 1 por defecto
                
                # Buscar la palabra 'privilege' para obtener el nivel
                try:
                    priv_index = parts.index('privilege')
                    user["permisos"] = int(parts[priv_index + 1])
                except (ValueError, IndexError):
                    pass # Se queda con permiso 1
                
                users_list.append(user)
                
    except Exception as e:
         return jsonify({"error": f"Error conectando o leyendo {real_hostname}: {str(e)}"}), 500

    return jsonify(users_list)


# --- Punto de entrada para ejecutar ---
if __name__ == '__main__':
    app.run(debug=True)