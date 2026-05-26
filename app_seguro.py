import sys
import csv
import json
import hashlib
import os
import xml.etree.ElementTree as ET
from pathlib import Path
from cryptography.fernet import Fernet
from auditoria_manager import AuditoriaManager
from PyQt6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, 
                             QHBoxLayout, QPushButton, QTableWidget, QTableWidgetItem, 
                             QFileDialog, QMessageBox, QLabel, QTextEdit, QHeaderView)
from PyQt6.QtCore import Qt

class CofreDadosGUI(QMainWindow):
    def __init__(self):
        super().__init__()
        self.auditoria = AuditoriaManager()
        self.arquivo_selecionado = None
        self.init_ui()
        self.auditoria.registrar_log("Sistema Iniciado via Interface Gráfica (PyQt)")

    def init_ui(self):
        self.setWindowTitle("Cofre de Dados - Segurança e Auditoria")
        self.setMinimumSize(800, 600)

        # Widget Central e Layout Principal
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        layout = QVBoxLayout(central_widget)

        # Cabeçalho e Status
        self.lbl_status = QLabel("Nenhum arquivo selecionado")
        self.lbl_status.setStyleSheet("font-weight: bold; color: #555;")
        layout.addWidget(self.lbl_status)

        # Área de Botões
        btn_layout = QHBoxLayout()
        btn_selecionar = QPushButton("Selecionar Arquivo")
        btn_selecionar.clicked.connect(self.selecionar_arquivo)
        
        btn_visualizar = QPushButton("Visualizar Conteúdo")
        btn_visualizar.clicked.connect(self.visualizar_conteudo)

        btn_copiar = QPushButton("Copiar e Criptografar")
        btn_copiar.clicked.connect(self.processar_copia_segura)

        btn_log = QPushButton("Ver Auditoria")
        btn_log.clicked.connect(self.exibir_auditoria)

        btn_layout.addWidget(btn_selecionar)
        btn_layout.addWidget(btn_visualizar)
        btn_layout.addWidget(btn_copiar)
        btn_layout.addWidget(btn_log)
        layout.addLayout(btn_layout)

        # Tabela de Dados
        self.table = QTableWidget()
        self.table.setColumnCount(2)
        self.table.setHorizontalHeaderLabels(["Campo / Linha", "Conteúdo"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.table)

    def selecionar_arquivo(self):
        caminho, _ = QFileDialog.getOpenFileName(self, "Selecionar Arquivo Confidencial", "", 
                                                "Arquivos Suportados (*.csv *.json *.xml*.txt);;Todos (*.*)")
        if caminho:
            self.arquivo_selecionado = caminho
            self.lbl_status.setText(f"Arquivo: {os.path.basename(caminho)}")
            self.auditoria.registrar_log(f"Arquivo selecionado via GUI: {caminho}")

    def visualizar_conteudo(self):
        if not self.arquivo_selecionado:
            QMessageBox.warning(self, "Aviso", "Selecione um arquivo primeiro!")
            return

        self.table.setRowCount(0)
        ext = Path(self.arquivo_selecionado).suffix.lower()

        try:
            if ext == ".csv":
                with open(self.arquivo_selecionado, newline='', encoding='utf-8') as f:
                    leitor = csv.reader(f)
                    for i, linha in enumerate(leitor):
                        row = self.table.rowCount()
                        self.table.insertRow(row)
                        self.table.setItem(row, 0, QTableWidgetItem(f"Linha {i+1}"))
                        self.table.setItem(row, 1, QTableWidgetItem(" | ".join(linha)))
            
            elif ext == ".json":
                with open(self.arquivo_selecionado, 'r', encoding='utf-8') as f:
                    dados = json.load(f)
                    for k, v in (dados.items() if isinstance(dados, dict) else enumerate(dados)):
                        row = self.table.rowCount()
                        self.table.insertRow(row)
                        self.table.setItem(row, 0, QTableWidgetItem(str(k)))
                        self.table.setItem(row, 1, QTableWidgetItem(str(v)))

            elif ext == ".xml":
                tree = ET.parse(self.arquivo_selecionado)
                root = tree.getroot()
                for child in root:
                    row = self.table.rowCount()
                    self.table.insertRow(row)
                    self.table.setItem(row, 0, QTableWidgetItem(child.tag))
                    self.table.setItem(row, 1, QTableWidgetItem(child.text or "Subelementos"))

            else:
                with open(self.arquivo_selecionado, 'r', encoding='utf-8') as f:
                    for i, linha in enumerate(f):
                        row = self.table.rowCount()
                        self.table.insertRow(row)
                        self.table.setItem(row, 0, QTableWidgetItem(f"Linha {i+1}"))
                        self.table.setItem(row, 1, QTableWidgetItem(linha.strip()))

            self.auditoria.registrar_log(f"O arquivo {os.path.basename(self.arquivo_selecionado)} foi visualizado na Tabela.")
            
        except Exception as e:
            QMessageBox.critical(self, "Erro", f"Erro ao ler arquivo: {e}")

    def processar_copia_segura(self):
        if not self.arquivo_selecionado:
            QMessageBox.warning(self, "Aviso", "Selecione um arquivo primeiro!")
            return

        destino = QFileDialog.getExistingDirectory(self, "Selecionar Pasta de Destino")
        if not destino:
            return

        try:
            chave = Fernet.generate_key()
            fernet = Fernet(chave)
            
            with open(self.arquivo_selecionado, "rb") as f:
                conteudo_original = f.read()

            conteudo_cripto = fernet.encrypt(conteudo_original)
            hash_original = hashlib.sha256(conteudo_original).hexdigest()

            nome_arq = os.path.basename(self.arquivo_selecionado)
            caminho_final = os.path.join(destino, f"SECURE_{nome_arq}")
            
            with open(caminho_final, "wb") as f:
                f.write(conteudo_cripto)

            with open(f"{caminho_final}.meta", "w") as f:
                f.write(f"HASH_SHA256: {hash_original}\n")
                f.write(f"KEY_FERNET: {chave.decode()}\n")

            self.auditoria.registrar_log(f"Arquivo copiado com criptografia para {destino}. Hash: {hash_original}")
            QMessageBox.information(self, "Sucesso", f"Cópia segura criada!\nHash: {hash_original}")

        except Exception as e:
            QMessageBox.critical(self, "Erro", f"Falha na segurança: {e}")

    def exibir_auditoria(self):
        logs = self.auditoria.obter_logs()
        dialog = QMessageBox(self)
        dialog.setWindowTitle("Histórico de Auditoria")
        dialog.setText("Logs de Auditoria Registrados:")
        dialog.setDetailedText(logs)
        dialog.exec()

if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = CofreDadosGUI()
    window.show()
    sys.exit(app.exec())