# client.py - Cliente con Interfaz Gráfica
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import socket
import threading
from crypto_utils import (
    generate_rsa_keypair, rsa_decrypt, rsa_encrypt,
    generate_aes_key, aes_gcm_encrypt, aes_gcm_decrypt,
    pack, unpack, b64e, b64d
)

HOST = "127.0.0.1"
PORT = 5000

class SecureClient:
    def __init__(self, root):
        self.root = root
        self.root.title("🔐 Cliente de Comunicación Segura - RSA + OTP + AES")
        self.root.geometry("800x600")
        self.root.configure(bg='#f0f0f0')
        
        # Variables de estado
        self.connected = False
        self.socket = None
        self.aes_key = None
        self.server_pub_pem = None
        
        self.setup_ui()
        
    def setup_ui(self):
        # Frame principal
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Título
        title_label = ttk.Label(main_frame, text="🔐 Sistema de Comunicación Segura", 
                               font=('Arial', 16, 'bold'))
        title_label.grid(row=0, column=0, columnspan=2, pady=(0, 20))
        
        # Panel de estado
        status_frame = ttk.LabelFrame(main_frame, text="Estado de Seguridad", padding="10")
        status_frame.grid(row=1, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))
        
        self.status_rsa = ttk.Label(status_frame, text="🔑 RSA: No iniciado", foreground="red")
        self.status_rsa.grid(row=0, column=0, sticky=tk.W)
        
        self.status_otp = ttk.Label(status_frame, text="🛡️ OTP: No iniciado", foreground="red")
        self.status_otp.grid(row=1, column=0, sticky=tk.W)
        
        self.status_aes = ttk.Label(status_frame, text="🔒 AES: No iniciado", foreground="red")
        self.status_aes.grid(row=2, column=0, sticky=tk.W)
        
        # Botón de conexión
        self.connect_btn = ttk.Button(main_frame, text="🚀 Conectar al Servidor", 
                                     command=self.connect_to_server)
        self.connect_btn.grid(row=2, column=0, columnspan=2, pady=10)
        
        # Panel de OTP (inicialmente oculto)
        self.otp_frame = ttk.LabelFrame(main_frame, text="Autenticación OTP", padding="10")
        self.otp_label = ttk.Label(self.otp_frame, text="OTP recibido:", font=('Arial', 12, 'bold'))
        self.otp_value = ttk.Label(self.otp_frame, text="------", font=('Courier', 14, 'bold'), 
                                  foreground="white")
        self.otp_confirm_btn = ttk.Button(self.otp_frame, text="✅ Confirmar OTP", 
                                         command=self.confirm_otp)
        
        # Panel de chat
        chat_frame = ttk.LabelFrame(main_frame, text="Comunicación Cifrada", padding="10")
        chat_frame.grid(row=4, column=0, columnspan=2, sticky=(tk.W, tk.E, tk.N, tk.S), pady=10)
        
        # Área de mensajes
        self.chat_area = scrolledtext.ScrolledText(chat_frame, height=15, state='disabled',
                                                  font=('Courier', 10))
        self.chat_area.grid(row=0, column=0, columnspan=2, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(0, 10))
        
        # Campo de entrada
        self.message_entry = ttk.Entry(chat_frame, font=('Arial', 11))
        self.message_entry.grid(row=1, column=0, sticky=(tk.W, tk.E), padx=(0, 10))
        self.message_entry.bind('<Return>', lambda e: self.send_message())
        
        self.send_btn = ttk.Button(chat_frame, text="📤 Enviar", command=self.send_message)
        self.send_btn.grid(row=1, column=1)
        
        # Configurar redimensionamiento
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(0, weight=1)
        main_frame.rowconfigure(4, weight=1)
        chat_frame.columnconfigure(0, weight=1)
        chat_frame.rowconfigure(0, weight=1)
        
        # Inicialmente deshabilitar controles de chat
        self.message_entry.configure(state='disabled')
        self.send_btn.configure(state='disabled')
    
    def log_message(self, message, color="black"):
        """Añade un mensaje al área de chat"""
        self.chat_area.configure(state='normal')
        self.chat_area.insert(tk.END, f"{message}\n")
        self.chat_area.configure(state='disabled')
        self.chat_area.see(tk.END)
    
    def update_status(self, component, status, success=True):
        """Actualiza el estado visual de los componentes de seguridad"""
        color = "green" if success else "red"
        if component == "rsa":
            self.status_rsa.configure(text=f"🔑 RSA: {status}", foreground=color)
        elif component == "otp":
            self.status_otp.configure(text=f"🛡️ OTP: {status}", foreground=color)
        elif component == "aes":
            self.status_aes.configure(text=f"🔒 AES: {status}", foreground=color)
    
    def connect_to_server(self):
        """Inicia la conexión segura en un hilo separado"""
        if self.connected:
            return
        
        self.connect_btn.configure(state='disabled', text="🔄 Conectando...")
        self.log_message("🚀 Iniciando conexión segura al servidor...")
        
        # Ejecutar conexión en hilo separado para no bloquear la UI
        threading.Thread(target=self._connect_worker, daemon=True).start()
    
    def _connect_worker(self):
        """Worker thread para la conexión"""
        try:
            # Generar claves RSA del cliente
            self.log_message("🔑 Generando par de claves RSA (2048 bits)...")
            self.client_priv_pem, self.client_pub_pem = generate_rsa_keypair(2048)
            self.update_status("rsa", "Claves generadas", True)
            
            # Conectar al servidor
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.connect((HOST, PORT))
            self.log_message(f"✅ Conectado al servidor {HOST}:{PORT}")
            
            # Fase 1: Intercambio RSA
            self.log_message("🔄 Intercambiando claves públicas RSA...")
            msg = unpack(self._recvline())
            assert msg["type"] == "server_pubkey"
            self.server_pub_pem = msg["pem"].encode()
            
            self.socket.sendall(pack({"type": "client_pubkey", "pem": self.client_pub_pem.decode()}))
            self.update_status("rsa", "Intercambio completado", True)
            self.log_message("✅ Intercambio de claves RSA completado")
            
            # Fase 2: Autenticación OTP
            self.log_message("🛡️ Iniciando autenticación OTP...")
            msg = unpack(self._recvline())
            assert msg["type"] == "otp_challenge"
            
            # Descifrar OTP
            otp = rsa_decrypt(self.client_priv_pem, b64d(msg["otp_enc"])).decode()
            self.log_message("🔓 OTP descifrado correctamente")
            
            # Mostrar OTP en la interfaz
            self.root.after(0, self._show_otp, otp)
            
        except Exception as e:
            self.root.after(0, self._connection_error, str(e))
    
    def _show_otp(self, otp):
        """Muestra el panel OTP en la interfaz"""
        self.current_otp = otp
        self.otp_frame.grid(row=3, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=10)
        self.otp_label.grid(row=0, column=0, padx=(0, 10))
        self.otp_value.configure(text=otp)
        self.otp_value.grid(row=0, column=1, padx=(0, 10))
        self.otp_confirm_btn.grid(row=0, column=2)
        self.update_status("otp", "Token recibido", True)
        self.log_message(f"🎯 OTP recibido: {otp}")
        self.log_message("👆 Confirma el OTP para continuar con la autenticación")
    
    def confirm_otp(self):
        """Confirma el OTP y continúa con el establecimiento AES"""
        self.otp_confirm_btn.configure(state='disabled', text="🔄 Confirmando...")
        threading.Thread(target=self._confirm_otp_worker, daemon=True).start()
    
    def _confirm_otp_worker(self):
        """Worker para confirmar OTP"""
        try:
            # Enviar OTP cifrado de vuelta al servidor
            enc_for_server = rsa_encrypt(self.server_pub_pem, self.current_otp.encode())
            self.socket.sendall(pack({"type": "otp_response", "otp_enc": b64e(enc_for_server)}))
            
            # Esperar confirmación de autenticación
            msg = unpack(self._recvline())
            assert msg["type"] == "auth" and msg["status"] == "success"
            
            self.root.after(0, self._otp_success)
            
        except Exception as e:
            self.root.after(0, self._connection_error, f"Error en OTP: {str(e)}")
    
    def _otp_success(self):
        """Maneja el éxito de la autenticación OTP"""
        self.update_status("otp", "Autenticado", True)
        self.log_message("✅ Autenticación OTP exitosa")
        self.otp_frame.grid_remove()  # Ocultar panel OTP
        
        # Continuar con establecimiento AES
        threading.Thread(target=self._setup_aes_worker, daemon=True).start()
    
    def _setup_aes_worker(self):
        """Worker para establecer canal AES"""
        try:
            self.log_message("🔒 Generando clave AES-256 y estableciendo canal seguro...")
            
            # Generar clave AES
            self.aes_key = generate_aes_key(32)  # AES-256
            
            # Enviar clave cifrada con RSA al servidor
            enc_aes = rsa_encrypt(self.server_pub_pem, self.aes_key.key)
            self.socket.sendall(pack({"type": "aes_key", "key_enc": b64e(enc_aes)}))
            
            # Esperar confirmación
            msg = unpack(self._recvline())
            assert msg["type"] == "aes_ack"
            
            self.root.after(0, self._connection_complete)
            
        except Exception as e:
            self.root.after(0, self._connection_error, f"Error estableciendo AES: {str(e)}")
    
    def _connection_complete(self):
        """Finaliza el proceso de conexión"""
        self.connected = True
        self.update_status("aes", "Canal establecido", True)
        self.log_message("🎉 ¡Conexión segura establecida completamente!")
        self.log_message("📝 Todos los mensajes ahora están cifrados con AES-256-GCM")
        self.log_message("💬 Puedes enviar mensajes seguros...")
        
        # Habilitar controles de chat
        self.message_entry.configure(state='normal')
        self.send_btn.configure(state='normal')
        self.message_entry.focus()
        
        self.connect_btn.configure(text="✅ Conectado Seguro", state='disabled')
    
    def _connection_error(self, error):
        """Maneja errores de conexión"""
        self.log_message(f"❌ Error de conexión: {error}")
        self.connect_btn.configure(state='normal', text="🚀 Conectar al Servidor")
        messagebox.showerror("Error de Conexión", f"No se pudo establecer conexión segura:\n{error}")
    
    def _recvline(self):
        """Recibe una línea del socket"""
        data = b""
        while True:
            chunk = self.socket.recv(1)
            if not chunk:
                raise ConnectionError("Conexión cerrada por el servidor")
            data += chunk
            if chunk == b"\n":
                return data
    
    def send_message(self):
        """Envía un mensaje cifrado"""
        if not self.connected:
            return
        
        message = self.message_entry.get().strip()
        if not message:
            return
        
        self.message_entry.delete(0, tk.END)
        
        if message.lower() == "/bye":
            self.disconnect()
            return
        
        threading.Thread(target=self._send_message_worker, args=(message,), daemon=True).start()
    
    def _send_message_worker(self, message):
        """Worker para enviar mensaje"""
        try:
            self.root.after(0, self.log_message, f"📤 Tú: {message}")
            
            # Cifrar mensaje con AES-GCM
            bundle = aes_gcm_encrypt(self.aes_key, message.encode())
            self.socket.sendall(pack({"type": "secure", "bundle": bundle}))
            
            # Recibir respuesta
            reply = unpack(self._recvline())
            assert reply["type"] == "secure"
            
            # Descifrar respuesta
            plain = aes_gcm_decrypt(self.aes_key, reply["bundle"]).decode()
            self.root.after(0, self.log_message, f"📥 Servidor: {plain}")
            
        except Exception as e:
            self.root.after(0, self.log_message, f"❌ Error enviando mensaje: {str(e)}")
    
    def disconnect(self):
        """Desconecta del servidor"""
        if self.connected:
            try:
                bundle = aes_gcm_encrypt(self.aes_key, "/bye".encode())
                self.socket.sendall(pack({"type": "secure", "bundle": bundle}))
            except:
                pass
            
            self.socket.close()
            self.connected = False
            self.log_message("👋 Desconectado del servidor")
            self.connect_btn.configure(state='normal', text="🚀 Conectar al Servidor")
            self.message_entry.configure(state='disabled')
            self.send_btn.configure(state='disabled')

if __name__ == "__main__":
    root = tk.Tk()
    app = SecureClient(root)
    root.mainloop()