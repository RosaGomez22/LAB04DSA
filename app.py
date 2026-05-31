from flask import Flask, render_template, request, redirect, session, abort
from db import get_connection
import re  # Para validación estricta opcional (Input Validation)

app = Flask(__name__)

# 🔒 RECOMENDACIÓN: Usa una clave secreta fuerte y real, nunca "123" en producción
app.secret_key = "clave_secreta_altamente_segura_y_aleatoria_para_produccion"

# Configuración de Cookies de Sesión Seguras
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,  # Evita que JavaScript lea la cookie (Mitiga XSS de secuestro)
    SESSION_COOKIE_SECURE=False,   # Cambiar a True en producción usando HTTPS
    SESSION_COOKIE_SAMESITE='Lax'  # Mitiga ataques CSRF
)

# ==========================================
# LOGIN (MITIGADO CONTRA SQL INJECTION)
# ==========================================
@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = request.form.get("usuario", "").strip()
        pwd = request.form.get("password", "").strip()

        # Validación básica en backend
        if not user or not pwd:
            return render_template("login.html", error="Campos obligatorios")

        conn = get_connection()
        cursor = conn.cursor()

        # ✅ MITIGADO: Se usan marcadores de posición (%s) para aislar los datos del código
        query = "SELECT * FROM usuarios WHERE usuario = %s AND password = %s"
        cursor.execute(query, (user, pwd))

        result = cursor.fetchone()
        
        cursor.close()
        conn.close()

        if result:
            session["user"] = user
            return redirect("/sugerencias")
        else:
            # Mensaje genérico para no dar pistas al atacante (Fuerza Bruta)
            return render_template("login.html", error="Credenciales inválidas")

    return render_template("login.html")


# ==========================================
# SUGERENCIAS (MITIGADO CONTRA XSS Y SQLi)
# ==========================================
@app.route("/sugerencias", methods=["GET", "POST"])
def sugerencias():
    # Control de acceso seguro
    if "user" not in session:
        return redirect("/")

    conn = get_connection()
    cursor = conn.cursor()

    if request.method == "POST":
        mensaje = request.form.get("mensaje", "").strip()

        # Validación en el Servidor (Filtro por longitud o caracteres permitidos si fuera necesario)
        if mensaje:
            # ✅ MITIGADO CONTRA SQLi: El query para insertar también debe ser parametrizado
            query_insert = "INSERT INTO sugerencias (mensaje) VALUES (%s)"
            cursor.execute(query_insert, (mensaje,))
            conn.commit()

    # Lectura segura de datos
    cursor.execute("SELECT mensaje FROM sugerencias")
    datos = cursor.fetchall()
    
    cursor.close()
    conn.close()

    # ✅ MITIGADO CONTRA XSS: 
    # Al pasar los datos al render_template, Flask (a través de Jinja2) 
    # codifica de forma automática los caracteres peligrosos (ej: `<` se vuelve `&lt;`).
    return render_template("sugerencias.html", datos=datos)


if __name__ == "__main__":
    app.run(debug=True)