# Trabalho 1 Segurança computacional - Diffie-Hellman - Lucas Tavares Drumond - 231011650
# REQUIREMENTS: 
# pip install gmpy2

import random
import gmpy2 #  exclusivo à operações de aritmética modular e de inteiros grandes

# Função para calcular a exponenciação modular (base^expoente) % modulo de forma eficiente.
# Utiliza gmpy2.powmod para lidar com inteiros grandes.
def exponenciacao_modular(base, expoente, modulo):
    return gmpy2.powmod(base, expoente, modulo)

# Implementação do teste de primalidade de Miller-Rabin (numero a ser testado, numero de interações que determina a 
# probabilidade de n ser primo - por padrão 40, um numero alto que garante a eficiencia do miller-rabin).
def teste_miller_rabin(n, k=40):
    # Casos base para números menores.
    if n < 2: return False
    if n == 2 or n == 3: return True
    if n % 2 == 0: return False

    # Escreve n-1 como 2^r * d, onde d é ímpar.
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    # Realiza k iterações do teste.
    for _ in range(k):
        # Escolhe um 'a' aleatório no intervalo [2, n-2].
        a = random.randint(2, n - 2)
        # Calcula x = a^d mod n.
        x = exponenciacao_modular(a, d, n)
        # Verifica se x é 1 ou n-1 (condição forte de provável primalidade).
        if x == 1 or x == n - 1:
            continue
        # Itera r-1 vezes.
        for _ in range(r - 1):
            # Calcula x = x^2 mod n.
            x = exponenciacao_modular(x, 2, n)
            # Se x for n-1, o número pode ser primo.
            if x == n - 1:
                break
        else:
            # Se o loop terminar sem x ser n-1, o número é composto.
            return False
    # Se todas as iterações passarem, o número é provavelmente primo.
    return True

# Função para gerar um número primo grande com o número de bits especificado pelo usuário (preferencialmente 32).
# Utiliza o teste de Miller-Rabin para verificar a primalidade.
def geracao_primos_grandes(bits=1024, k=40):
    while True:
        # Gera um número aleatório com o número de bits especificado.
        p = random.getrandbits(bits)
        # Garante que o número é ímpar e está dentro do range dos bits.
        # O OR com (1 << bits - 1) define o bit mais significativo para garantir o tamanho.
        # O OR com 1 garante que o número é ímpar.
        p |= (1 << bits - 1) | 1
        # Aplica o teste de Miller-Rabin para verificar se o número é provavelmente primo.
        if teste_miller_rabin(p, k):
            return p

# Implementação do Algoritmo de Euclides Estendido.
# Calcula o MDC(a, b) e os coeficientes x, y tais que ax + by = MDC(a, b).
def euclides_estendido(a, b):
    if a == 0:
        return b, 0, 1
    gcd, x1, y1 = euclides_estendido(b % a, a)
    x = y1 - (b // a) * x1
    y = x1
    return gcd, x, y

# Função para calcular o inverso modular de 'a' módulo 'm'.
# Retorna x tal que (a * x) % m = 1, ou None se o inverso não existir.
def inverso_modular(a, m):
    gcd, x, y = euclides_estendido(a, m)
    # O inverso modular só existe se o MDC(a, m) for 1.
    if gcd != 1:
        return None
    # Garante que o resultado seja positivo.
    return (x % m + m) % m

# Função para fatorar um número inteiro e retornar seus fatores primos.
def fatorar_numero(n):
    fatores = set()
    d = 2
    temp = n
    while d * d <= temp:
        if temp % d == 0:
            fatores.add(d)
            while temp % d == 0:
                temp //= d
        d += 1
    if temp > 1:
        fatores.add(temp)
    return list(fatores)

# Função para encontrar uma raiz primitiva módulo p.
# Uma raiz primitiva 'g' para um módulo 'p' é um gerador do grupo multiplicativo (Z/pZ)*.
# Isso significa que as potências de 'g' de 1 até p-1 geram todos os números de 1 a p-1 módulo p.
# Condição: g^((p-1)/q) != 1 (mod p) para cada fator primo q de (p-1).
def encontrar_raiz_primitiva(p):
    # Fatora p-1 para obter seus fatores primos.
    fatores_p_menos_1 = fatorar_numero(p - 1)

    # Itera sobre possíveis candidatos a raiz primitiva de 2 até p-1.
    for g in range(2, p):
        is_primitive_root = True
        # Para cada fator primo 'q' de (p-1), verifica a condição.
        for q in fatores_p_menos_1:
            # Se g^((p-1)/q) mod p for igual a 1, então 'g' não é uma raiz primitiva.
            if exponenciacao_modular(g, (p - 1) // q, p) == 1:
                is_primitive_root = False
                break
        # Se 'g' passou em todos os testes, ele é uma raiz primitiva.
        if is_primitive_root:
            return g
    return None # Retorna None se nenhuma raiz primitiva for encontrada

# Função para gerar as chaves pública e privada para o ElGamal.
# p: Um número primo grande (parâmetro público).
# g: Uma raiz primitiva módulo p (parâmetro público).
# Retorna (chave_publica, chave_privada).
def gerar_chaves_elgamal(p, g):
    # Gera a chave privada 'x' aleatoriamente no intervalo [2, p-2].
    # 'x' é mantido em segredo pelo participante.
    x = random.randint(2, p - 2)
    # Calcula a chave pública 'y' = g^x mod p.
    # 'y' é tornado público.
    y = exponenciacao_modular(g, x, p)
    # A chave pública é (p, g, y) e a chave privada é x.
    return (y, x)

# Função para criptografar uma mensagem 'm' usando a chave pública do ElGamal.
# p, g, y: Chave pública do destinatário.
# m: A mensagem a ser criptografada (deve ser um inteiro entre 0 e p-1).
# Retorna o texto cifrado (a, b).
def criptografar_elgamal(p, g, y, m):
    if not (0 <= m < p):
        raise ValueError("A mensagem deve ser um inteiro entre 0 e p-1")

    # Escolhe um número aleatório 'k' (nonce) no intervalo [2, p-2].
    # 'k' deve ser relativamente primo a p-1. Para primos p, isso significa 1 < k < p-1.
    # É importante que 'k' seja mantido em segredo e usado apenas uma vez por mensagem.
    k = random.randint(2, p - 2)

    # Calcula o primeiro componente do texto cifrado: a = g^k mod p.
    a = exponenciacao_modular(g, k, p)
    # Calcula o segundo componente do texto cifrado: b = (m * y^k) mod p.
    # y^k mod p é usado como uma chave de sessão efêmera.
    b = (m * exponenciacao_modular(y, k, p)) % p

    return (a, b)

# Função para descriptografar um texto cifrado (a, b) usando a chave privada do ElGamal.
# p: O número primo público.
# x: A chave privada do destinatário.
# a, b: O texto cifrado.
# Retorna a mensagem original 'm'.
def descriptografar_elgamal(p, x, a, b):
    # Calcula s = a^x mod p.
    s = exponenciacao_modular(a, x, p)
    # Calcula o inverso modular de s modulo p.
    # s_inv * s = 1 mod p.
    s_inv = inverso_modular(s, p)
    if s_inv is None:
        raise ValueError("Não foi possível calcular o inverso modular para descriptografia.")

    # Calcula a mensagem original: m = (b * s_inv) mod p.
    m = (b * s_inv) % p

    return m

# Converte uma string para um inteiro grande, tratando a string como uma sequência de bytes em base 256.
def string_to_int(text):
    num = 0
    for char in text:
        num = num * 256 + ord(char)
    return num

# Converte um inteiro grande de volta para uma string, operando em base 256.
def int_to_string(num):
    if num == 0:
        return ""
    text = ""
    while num > 0:
        text = chr(num % 256) + text
        num //= 256
    return text

# Variáveis globais para armazenar os parâmetros e chaves do ElGamal
_p = None
_g = None
_xA = None # Chave privada de A
_yA = None # Chave pública de A
_xB = None # Chave privada de B
_yB = None # Chave pública de B

def menu_gerar_parametros_publicos():
    global _p, _g
    print("\n--- Gerar Parâmetros Públicos (p, g) ---")

    while True:
        try:
            bits_input = input("Digite o número de bits para o primo (P). Preferencialmente 32 bits: ")
            bits_primo = int(bits_input)
            if bits_primo < 8 or bits_primo > 4096:
                print("Número de bits inválido. Por favor, insira um valor entre 8 e 4096.")
            else:
                break
        except ValueError:
            print("Entrada inválida. Por favor, digite um número inteiro para os bits.")

    print(f"Gerando um número primo grande p com {bits_primo} bits... com a biblioteca random")
    _p = geracao_primos_grandes(bits=bits_primo, k=40)
    if _p is None:
        print("Erro: Não foi possível gerar um número primo grande.")
        return

    print(f"Primo p gerado: {_p}")
    input("Pressione Enter para gerar uma raiz primitiva g para p:")
    print("Encontrando uma raiz primitiva g para p...")
    _g = encontrar_raiz_primitiva(_p)
    if _g is None:
        print("Erro: Não foi possível encontrar uma raiz primitiva para p.")
        _p = None # Limpa p se g não for encontrado
        return

    print(f"Raiz primitiva g encontrada: {_g}")
    print(f"Parâmetros públicos atualizados:\n  p = {_p}\n  g = {_g}")

def menu_gerar_chaves_a_b():
    global _xA, _yA, _xB, _yB
    print("\n--- Gerar Chaves de GARRINCHA e ROBERTO VITO ---")
    if _p is None or _g is None:
        print("Por favor, gere os parâmetros públicos (p, g) primeiro (Opção 1).")
        return

    print("Gerando chaves para o Participante GARRINCHA...")
    _yA, _xA = gerar_chaves_elgamal(_p, _g)
    print(f"  Chave Pública de GARRINCHA (yA) = {_yA}\n  Chave Privada de GARRINCHA (xA) = {_xA}")

    input("Pressione Enter para gerar as chaves do participante ROBERTO VITO:")

    print("Gerando chaves para o Participante ROBERTO VITO...")
    _yB, _xB = gerar_chaves_elgamal(_p, _g)
    print(f"  Chave Pública de ROBERTO VITO (yB) = {_yB}\n  Chave Privada de ROBERTO VITO (xB) = {_xB}")

    print("Chaves de GARRINCHA e ROBERTO VITO geradas com sucesso.")

def menu_criptografar_e_descriptografar():
    print("\n--- Criptografar e Descriptografar ---")
    if _p is None or _g is None or _yB is None or _xB is None:
        print("Por favor, gere os parâmetros públicos (p, g) e as chaves de B primeiro (Opções 1 e 2).")
        return

    print("Participante GARRINCHA irá criptografar uma mensagem para ROBERTO VITO.")

    if _p is None:
        print("Erro: p não está definido.")
        return

    #Calcula maximo de caracteres que podem ser criptografados (32 bits = aprox 4) limitado pelo valor de p
    caracteres_maximos_para_crptografia = (_p - 1).bit_length() // 8

    while True:
        mensagem_original_str = input(f"Digite a mensagem de texto (máx. aproximadamente {caracteres_maximos_para_crptografia} caracteres para primo de {(_p-1).bit_length()} bits): ")
        if not mensagem_original_str:
            print("Mensagem não pode ser vazia. Por favor, digite um texto.")
            continue

        mensagem_original_int = string_to_int(mensagem_original_str)

        if mensagem_original_int >= _p:
            print(f"A mensagem digitada é muito longa ou resulta em um número maior ou igual a p. O valor máximo que pode ser criptografado é {_p - 1}.")
            print(f"Por favor, tente uma mensagem mais curta. Para este primo de {(_p-1).bit_length()} bits, o ideal é no máximo {caracteres_maximos_para_crptografia} caracteres.")
            continue
        break

    print(f"Mensagem original de GARRINCHA (string): '{mensagem_original_str}'")
    print(f"Mensagem original de GARRINCHA (inteiro para criptografia): {mensagem_original_int}")

    c1, c2 = criptografar_elgamal(_p, _g, _yB, mensagem_original_int)
    print(f"Mensagem criptografada por GARRINCHA (texto cifrado):\n  c1 = {c1}\n  c2 = {c2}")

    input("Pressione Enter para continuar com a descriptografia...")

    print("\nParticipante ROBERTO VITO irá descriptografar a mensagem.")
    try:
        mensagem_descriptografada_int = descriptografar_elgamal(_p, _xB, c1, c2)
        mensagem_descriptografada_str = int_to_string(mensagem_descriptografada_int)

        print(f"Mensagem descriptografada por ROBERTO VITO (inteiro): {mensagem_descriptografada_int}")
        print(f"Mensagem descriptografada por ROBERTO VITO (string): '{mensagem_descriptografada_str}'")

        if mensagem_descriptografada_str == mensagem_original_str:
            print("Status: Descriptografia bem-sucedida! A mensagem foi recuperada corretamente.")
        else:
            print("Status: ERRO na descriptografia! A mensagem recuperada não corresponde à original.")
            print(f"Original (string): '{mensagem_original_str}'")
            print(f"Descriptografada (string): '{mensagem_descriptografada_str}'")
    except ValueError as e:
        print(f"Erro durante a descriptografia: {e}")

def main_menu():
    while True:
        print("\n--- Menu Principal ElGamal ---")
        print("1. Gerar Parâmetros Públicos (p, g)")
        print("2. Gerar Chaves de GARRINCHA e ROBERTO VITO")
        print("3. Criptografar e Descriptografar Mensagem")
        print("4. Sair")

        escolha = input("Escolha uma opção: ")

        if escolha == '1':
            menu_gerar_parametros_publicos()
        elif escolha == '2':
            menu_gerar_chaves_a_b()
        elif escolha == '3':
            menu_criptografar_e_descriptografar()
        elif escolha == '4':
            print("Saindo do programa.")
            break
        else:
            print("Opção inválida. Por favor, tente novamente.")

main_menu()