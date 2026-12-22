# AWS IAM & Identity as Control Plane

**Youtube Link:** &lt;incluir URL&gt;

<p align="center">
  <b>Español</b> •
  <a href="README.md">Português / English</a>
</p>

<p align="center">
  <img src="docs/topologia.svg" alt="Topología del IAM & Identity as Control Plane" width="900">
</p>

---

## 🌎 Español

En el episodio anterior ciframos el dato y pusimos la clave bajo control. Quedó una pregunta en el aire: **¿quién puede pedirle a la clave que descifre?** Eso es identidad.

El problema de identidad más común en AWS no es la falta de permisos. Es el **exceso**. El AdministratorAccess dado "solo para resolver rápido", la role que nadie usa hace meses y sigue ahí, la trust policy que confía en quien no debía. Un anillo para gobernarlos a todos, y nadie quiere devolverlo.

> **Un privilegio que nadie usa es solo un riesgo esperando su turno.**

Este repositorio resuelve eso con el mismo contrato de siempre, scan, plan y remediate, para usuarios y roles de IAM, permission sets de IAM Identity Center, IAM Access Analyzer, AWS Config, Control Tower y la política de contraseñas de la cuenta.

> Este repositorio es parte de la serie **AWS Security Control Plane** y nace del template [AWS Security Control Plane Scripts](https://github.com/wagnermazevedo/AWS-Security-Control-Plane-Scripts): mismo contrato, mismas salidas, mismo `test-control-plane.sh`.
>
> Esta guía en español cubre las **instrucciones de uso**. Permisos, la carpeta `policies/`, cómo agregar un control y la estructura completa están en el [README principal](README.md) (portugués e inglés).
>
> ⚠️ **Ejecútalo en una cuenta de pruebas.** El laboratorio crea identidades con privilegios de más a propósito, todas con la etiqueta `id-lab=true`.

### Antes que nada: clona (o actualiza) la serie en AWS CloudShell

AWS CloudShell es una terminal en el navegador que ya viene autenticada, con la AWS CLI y Git instalados. Es la forma más rápida de probar toda la serie.

```bash
cd ~
for repo in $(gh repo list wagnermazevedo -L 100 --json name -q '.[].name' | grep -E '^AWS-.*Control-Plane'); do
    if [ -d "$repo/.git" ]; then
        git -C "$repo" pull --ff-only          # ya clonado: solo actualiza
    else
        gh repo clone "wagnermazevedo/$repo"   # primera vez: clona
    fi
done
```

El mismo comando sirve para la primera vez y para actualizar después. El `--ff-only` nunca mezcla cambios: si modificaste algún archivo localmente, Git te avisa y no toca ese repositorio. (Si la GitHub CLI no está autenticada, ejecuta `gh auth login` antes.)

### Los controles de este episodio

Los IDs son `ID.x` para no chocar con los `IAM.x` de Security Hub.

| Control | Qué verifica | Decisión | Acción |
|---|---|---|---|
| ID.1 | IAM Access Analyzer de acceso externo habilitado en la región | AUTO | Crea el analyzer `id-control-plane-analyzer` (gratuito) |
| ID.2 | Política de contraseñas fuerte en la cuenta | AUTO | La endurece, sin aflojar nunca lo que ya era más estricto |
| ID.3 | Usuario, role o permission set con `AdministratorAccess` o `*:*` | MANUAL | Runbook: cambiar por una política de mínimo privilegio |
| ID.4 | Usuario con contraseña de consola y sin MFA | MANUAL | Runbook: habilitar MFA o migrar a Identity Center |
| ID.5 | Usuario con políticas adjuntas directamente, en lugar de un grupo | MANUAL | Runbook: mover a un grupo o permission set |
| ID.6 | Role sin uso hace más de `unused_days` (por defecto 90) | AUTO | Cuarentena reversible: adjunta `AWSDenyAll` y la etiqueta `quarantined-by` |
| ID.7 | Role del alcance sin permissions boundary | AUTO | Adjunta el boundary `id-control-plane-boundary` |
| ID.8 | Trust policy con `Principal "*"` o cuenta externa sin `sts:ExternalId` | MANUAL | Runbook: restringir el principal y exigir ExternalId |
| ID.9 | Trust policy que confía en una cuenta **fuera de la organización** | MANUAL | Runbook: confirmar al socio, exigir ExternalId o usar `aws:PrincipalOrgID` |
| ID.10 | Hallazgos **activos** de acceso externo en IAM Access Analyzer | MANUAL | Lista los hallazgos con recurso, principal y acciones |
| ID.11 | Reglas de **AWS Config** para identidad activas | AUTO | Crea las reglas administradas que faltan |
| ID.12 | Controles de identidad de **Control Tower** habilitados en la OU de la cuenta | MANUAL | Solo lee: muestra lo que falta y el comando listo |
| POL.1 a POL.4 | Reglas declarativas de la carpeta `policies/` | MANUAL | Señala la política y el `Sid` del statement |

**¿Por qué quitar privilegios es MANUAL?** Porque romper el acceso de alguien en producción es peor que el riesgo por un día más. El módulo muestra quién tiene el anillo, y tú decides con el responsable.

### Cómo funciona: scan, plan y remediate

1. **Scan, que solo mira.** Lista usuarios y roles con sus etiquetas, separa los del alcance y solo abre los detalles (políticas, MFA, último uso, trust policy) de quienes están en él.
2. **Plan, que solo decide.** Cruza cada ítem con `config/identity_map.yaml` y los archivos de `config/controls/`, y escribe un plan: `AUTO`, `MANUAL`, `EXCEPTION` o `NO_ACTION`.
3. **Remediate, que actúa con cuidado.** Por defecto se ejecuta en dry-run. En modo apply lee cada identidad en vivo otra vez, verifica alcance y excepción, corrige y verifica de nuevo al final (`VERIFIED`).

> **La regla de oro:** nada se borra. El módulo nunca borra usuarios, roles ni políticas. La cuarentena es una política adjunta y una etiqueta, y se quita con dos comandos.

### Manos a la obra en AWS CloudShell

Todos los comandos se ejecutan desde tu `$HOME`, en una **cuenta de pruebas**, en `us-east-1`.

**1. Clona e instala**

```bash
cd ~
git clone https://github.com/wagnermazevedo/AWS-IAM-Identity-as-Control-Plane.git
pip3 install --user -r ~/AWS-IAM-Identity-as-Control-Plane/requirements.txt
```

**2. Monta la Tierra Media**

```bash
cd ~
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/99_iam_lab_setup.py --region us-east-1
```

Escribe `LAB` para confirmar. El script 99 guarda la política de contraseñas actual de la cuenta (para que el `--destroy` la restaure) y crea el stack `id-control-plane-lab` (`lab_insecure/identity-lab.yaml`):

El lab se cuenta en **casos de uso**, del más simple hasta la cadena de trust, con varias identidades por caso:

| Caso de uso | Identidades | El problema | Control |
|---|---|---|---|
| 1. Quién tiene el anillo | Roles `id-lab-aragorn`, `id-lab-isildur` e `id-lab-denethor` | `AdministratorAccess` "solo para resolver rápido" | ID.3 |
| 2. La excepción con dueño | Roles `id-lab-gandalf` e `id-lab-galadriel` | `AdministratorAccess` con `id-exception` y `exception-owner` | EXCEPTION |
| 3. La Comunidad, pero no | Usuarios `id-lab-frodo`, `id-lab-gimli` e `id-lab-eowyn` | Política administrada adjunta directamente al usuario | ID.5 |
| 4. Mi tesoro | Roles `id-lab-gollum`, `id-lab-shelob` e `id-lab-radagast` | Nadie las usa | ID.6 |
| 5. El curioso sin límite | Role `id-lab-pippin` | Sin permissions boundary, con `iam:CreateUser` y `sts:AssumeRole` en `*` | ID.7 y POL.1 |
| 6. El aliado que traicionó | Role `id-lab-saruman` | Trust policy en otra cuenta sin `sts:ExternalId` | ID.8 |
| 7. La cadena de trust | `id-lab-saruman` → `id-lab-grima` → `id-lab-theoden` → `id-lab-denethor` | Cada eslabón parece inofensivo, pero la cadena termina en el admin | ID.8, ID.7, ID.6, ID.3 y POL.1 |

Para que el lab no se vuelva un riesgo real, todo admin nace con el boundary `id-lab-boundary`, que solo deja leer IAM. Quien nace sin boundary (Pippin, Saruman, Gríma y Théoden) solo tiene `ViewOnlyAccess` y, en la cadena, el `sts:AssumeRole` del siguiente eslabón. Ningún usuario tiene contraseña ni clave. Saruman confía en la **cuenta de administración de tu organización**, que el 99 descubre solo (nunca queda guardada en el repositorio); para usar otra cuenta tuya de la organización, agrega `--saruman-account <cuenta>`. El diagrama de la cadena está en la sección en portugués del README.

Después de crearlas, el 99 usa una vez cada role que debe pasar el ID.6 (Aragorn, Isildur, Pippin, Gandalf y Galadriel) y recorre la cadena completa, de Saruman a Denethor. Gollum, Shelob y Radagast se quedan quietos. IAM puede tardar algunas horas en mostrar el último uso, así que **ejecuta el 99 con bastante anticipación** antes de grabar o de probar el ID.6. Para solo ver el estado, sin cambiar nada, usa `--list`.

**3. Scan**

```bash
cd ~
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/00_iam_scan.py --region us-east-1
```

Con el valor por defecto de 90 días, las roles recién creadas del caso de uso 4 todavía no cuentan como olvidadas. Para ver el ID.6 de inmediato, cambia `unused_days` a `0` en `config/controls/ID.6.yaml`. **Después, vuelve a 90.**

**4. Plan**

```bash
cd ~
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/01_iam_plan.py
```

El plan toma solo el scan más reciente y guarda `outputs/remediation_plan.yaml`.

**5. Remediate: primero dry-run, después apply**

```bash
cd ~
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/02_iam_remediate.py --region us-east-1 --mode dry-run
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/02_iam_remediate.py --region us-east-1 --mode apply
```

En el apply: se crea el analyzer, la política de contraseñas queda fuerte, Gollum, Shelob y Radagast entran en cuarentena y Pippin, Saruman, Gríma y Théoden reciben el boundary. Todo `VERIFIED`. Los admins, los usuarios con política directa y Saruman quedan como `MANUAL`, con el motivo, y Gandalf y Galadriel como `EXCEPTION`.

**6. "¡No pasarás!" (script 03, solo lectura)**

```bash
cd ~
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/03_iam_boundary_check.py --region us-east-1 --role id-lab-pippin
```

El script le pregunta al IAM Policy Simulator si la role puede crear usuarios, crear claves, adjuntar políticas, detener CloudTrail o salir de la organización. Ejecútalo antes y después del apply: la política de Pippin sigue pidiendo `iam:CreateUser`, y el boundary lo corta.

**7. La evidencia**

```bash
cd ~
cat "$(ls -td ~/AWS-IAM-Identity-as-Control-Plane/outputs/2*/ | head -1)summary.md"
```

**8. Desmonta**

```bash
cd ~
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/99_iam_lab_setup.py --region us-east-1 --destroy
```

El `--destroy` quita la cuarentena y el boundary del módulo de las roles del lab, borra el stack, borra la `id-control-plane-boundary` (solo si tiene la etiqueta `ManagedBy` y nadie más la usa) y **restaura la política de contraseñas** que tenía la cuenta. El analyzer `id-control-plane-analyzer` se queda, porque es gratuito y útil.

### Con el orquestador del template

```bash
cd ~
bash ~/AWS-IAM-Identity-as-Control-Plane/test-control-plane.sh AWS-IAM-Identity-as-Control-Plane
```

### Modo grabación

Viene **activado por defecto**: en la terminal, en el `summary.md` y en los CSV, el número de cuenta, ARNs, IDs y nombres de identidades fuera del laboratorio se enmascaran. Los nombres del laboratorio (`id-lab-…` e `id-control-plane…`) siguen legibles. YAML y JSON quedan con los valores reales: no los abras durante la grabación. Para ver todo real, agrega `--no-mask` (o `SCP_MASK=0`).

### Cuánto cuesta

**Cero.** IAM, IAM Identity Center y Access Analyzer de **acceso externo** son gratuitos. La única excepción es el **ID.11**: las reglas de AWS Config cobran por evaluación (centavos en una cuenta de pruebas). El `--destroy` borra las reglas que creó el módulo.

### Pruebas

```bash
cd ~
python3 -m unittest discover -s ~/AWS-IAM-Identity-as-Control-Plane/tests -v
```

Las pruebas se ejecutan en una cuenta simulada, sin AWS, y validan cada llamada contra el modelo oficial de la API de botocore.

### Desafío de la semana

¡Escribe el **ID.13: usuario sin login hace 90 días**, con la contraseña de consola desactivada (reversible)! El paso a paso está en [docs/desafio-id13.md](docs/desafio-id13.md) (en portugués). Envía un pull request: los mejores aparecen en el próximo episodio. Y al final, no olvides el `--destroy`.
