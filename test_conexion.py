from netmiko import ConnectHandler

# Asegúrate de tener SSH habilitado en tu router
# y que este usuario y contraseña existan.
R1 = {
    "device_type": "cisco_ios",
    "host": "192.168.100.1",  # La IP de EDGE
    "username": "admin",
    "password": "admin",
}

try:
    print(f"--- Conectando a {R1['host']} ---")
    
    # Establece la conexión SSH
    net_connect = ConnectHandler(**R1)
    
    # Entra al modo privilegiado (enable)
    net_connect.enable()
    
    # Ejecuta un comando
    output = net_connect.send_command("show ip interface brief")
    
    # Cierra la conexión
    net_connect.disconnect()
    
    print("--- ¡Conexión Exitosa! ---")
    print(output)

except Exception as e:
    print(f"Error al conectar: {e}")