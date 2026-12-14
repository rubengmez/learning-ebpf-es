# Capítulo 9. eBPF para seguridad

Ya has visto cómo se puede usar eBPF para observar eventos en todo el sistema e informar de la información relacionada con esos eventos a herramientas del espacio de usuario. En este capítulo aprenderás a crear, a partir del concepto de detección de eventos, herramientas de seguridad basadas en eBPF para detectar e incluso bloquear actividades maliciosas. En primer lugar, te ayudaré a entender en qué se diferencia la seguridad de otros tipos de observabilidad.

> [!TIP]
>
> El código de ejemplo de este capítulo está en el directorio _chapter9_ del [repositorio de GitHub](http://github.com/lizrice/learning-ebpf).

## La observabilidad de seguridad necesita políticas y contexto

Una herramienta de seguridad se distingue de una herramienta de observabilidad que informa de eventos en que la de seguridad tiene que poder distinguir entre los eventos esperados en funcionamiento normal y los eventos que pueden indicar que se está produciendo una actividad maliciosa. Por ejemplo, supongamos que hay una aplicación que en su procesamiento normal escribe datos en un fichero local. Supongamos que esa aplicación escribe en _/home/\<username>/\<filename>_, entonces, desde el punto de vista de la seguridad, no te interesaría esa actividad. Pero si la aplicación escribe en una de las muchas ubicaciones de ficheros sensibles en Linux, querrás recibir una notificación. Por ejemplo, es improbable que necesite modificar la información de contraseñas almacenada en _/etc/passwd_.

La política no solo debe tener en cuenta el comportamiento normal cuando el sistema funciona con normalidad, sino también el comportamiento esperado en las rutas de error. Por ejemplo, si un disco físico se llena, una aplicación puede empezar a enviar mensajes de red para avisar al usuario de esa situación. Esos mensajes de red no deberían considerarse eventos de seguridad: aunque son inusuales, no son sospechosos. Teniendo en cuenta que las rutas de error pueden plantear dificultades a la hora de crear una política eficaz, trataremos este reto más adelante en este capítulo.

Definir qué es un comportamiento esperado y qué comportamientos inesperados son aceptables es el trabajo de una política. Una herramienta de seguridad comparará la actividad con la política y actuará cuando la actividad salga del ámbito de la política y se vuelva sospechosa. Esa actuación suele consistir en generar un registro de eventos de seguridad, que normalmente se envía a una plataforma de gestión de información y eventos de seguridad (SIEM, Security Information and Event Management). También puede alertar a personas para que investiguen el evento que se ha producido.

Cuanto más contexto obtenga el personal investigador, más probabilidades tendrá de encontrar la causa raíz del evento y de determinar si se trató de un ataque, qué componentes se vieron afectados, cómo se produjo el ataque, cuándo se produjo y quién es el responsable. Como muestra la Figura 9-1, para poder responder a este tipo de preguntas hace falta una herramienta que pase del mero registro a lo que propiamente puede llamarse «observabilidad de seguridad».

![](./figure-9-1.jpg)

_Figura 9-1. Para lograr la observabilidad de seguridad, también se necesita información de contexto cuando se detecta un evento fuera de la política_

Vamos a explorar algunas de las formas en que los programas eBPF se usan para detectar y aplicar eventos de seguridad. Como ya sabes, los programas eBPF pueden adjuntarse a diversos eventos, y un conjunto de eventos que se ha usado a menudo con fines de seguridad a lo largo de los años son las llamadas al sistema. Empezaremos hablando de las llamadas al sistema, pero, como verás, es posible que las llamadas al sistema no sean el método más eficaz para utilizar eBPF en herramientas de seguridad. Más adelante en este capítulo presentaremos algunos métodos más nuevos y complejos.

## Uso de las llamadas al sistema para tratar eventos de seguridad

Las llamadas al sistema son la interfaz entre las aplicaciones del espacio de usuario y el núcleo. Si puedes limitar las llamadas al sistema que puede utilizar una aplicación, puedes limitar lo que puede hacer. Por ejemplo, si impides que una aplicación ejecute las llamadas al sistema de la familia `open*()`, no podrá abrir ficheros. Si tienes una aplicación y no quieres que abra ficheros, quizá quieras crear esa restricción de modo que, incluso si la aplicación se ve comprometida, no pueda abrir ficheros maliciosamente. Si has estado usando Docker o Kubernetes en los últimos años, es muy probable que ya hayas tenido contacto con una herramienta de seguridad que usa BPF para limitar las llamadas al sistema: seccomp.

### Seccomp

seccomp es la abreviatura de «computación segura (SECure COMPuting)». En su modo original o "estricto", seccomp se usa para limitar las llamadas al sistema que un proceso puede utilizar a un subconjunto muy pequeño: `read()`, `write()`, `_exit()` y `sigreturn()`. El objetivo de ese modo estricto es permitir al usuario ejecutar código no confiable (quizá un programa descargado de Internet) sin que ese código haga cosas maliciosas.

El modo estricto es muy restrictivo y muchas aplicaciones necesitan usar un conjunto mayor de llamadas al sistema, pero eso no significa que necesiten las 400 o más llamadas al sistema. Por consiguiente, tiene sentido adoptar un enfoque más flexible para limitar el conjunto de llamadas que puede utilizar cualquier aplicación concreta. Esa es la razón de que la mayoría de quienes venimos del ámbito de los contenedores hayamos conocido el estilo de seccomp que hay tras esto y que, más apropiadamente, se llama seccomp-bpf. Ese modo de seccomp no usa un subconjunto fijo de llamadas al sistema permitidas, sino que usa código BPF para filtrar las llamadas al sistema permitidas y no permitidas.

En seccomp-bpf se carga un conjunto de instrucciones BPF que actúan como filtro. Cada vez que se invoca una llamada al sistema, se activa el filtro. El código del filtro puede acceder a los parámetros pasados a la llamada al sistema, de modo que puede tomar decisiones basándose en la propia llamada al sistema y en los parámetros que se le pasan. El resultado es una de varias acciones posibles, entre ellas:

- Permitir que la llamada al sistema continúe
- Devolver un código de error a la aplicación del espacio de usuario
- Matar el hilo
- Notificar a una aplicación del espacio de usuario (seccomp-unotify) (desde la versión 5.0 del núcleo)

> [!TIP]
>
> Si quieres intentar escribir tu propio código de filtro BPF, Michael Kerrisk ofrece algunos buenos ejemplos en [https://man7.org/training/download/secisol_seccomp_slides.pdf](https://man7.org/training/download/secisol_seccomp_slides.pdf).

Algunos parámetros pasados a una llamada al sistema son punteros, y el código BPF de seccomp-bpf no puede desreferenciar esos punteros. Esto limita la flexibilidad de un perfil seccomp, porque en el proceso de decisión solo puede usar parámetros por valor. Además, debe aplicarse al arrancar el proceso: no puedes modificar un perfil que ya se esté aplicando a un proceso de aplicación dado.

Es muy probable que hayas usado seccomp-bpf sin escribir código BPF, porque ese código suele derivar de un perfil seccomp legible por humanos. El [perfil predeterminado de Docker](https://github.com/moby/moby/blob/master/profiles/seccomp/default.json) es un buen ejemplo. Se trata de un perfil genérico diseñado para poder usarse con casi cualquier aplicación normal en contenedores. Inevitablemente, eso significa que permite la mayoría de las llamadas al sistema y solo prohíbe unas pocas llamadas al sistema que difícilmente encajarían en ninguna aplicación, siendo `reboot()` un buen ejemplo.

[Aqua Security señala](https://blog.aquasec.com/aqua-3.2-preventing-container-breakouts-with-dynamic-system-call-profiling) que la mayoría de las aplicaciones en contenedores usan entre 40 y 70 llamadas al sistema. Para mejorar la seguridad, lo mejor es usar para cada aplicación concreta un perfil más restrictivo que solo permita las llamadas al sistema que realmente se usan.

### Generación de perfiles seccomp

Si le pidieras a un desarrollador de aplicaciones típico que te dijera qué llamadas al sistema invocará su programa, es muy probable que obtuvieras una mirada de desconcierto. No hay ninguna intención de insultar con esto. Es simplemente que las abstracciones de alto nivel que ofrecen los lenguajes de programación que usan la mayoría de los desarrolladores están muy lejos de los detalles de las llamadas al sistema. Por ejemplo, quizá sepan qué ficheros abre su aplicación, pero es improbable que te digan si esos ficheros se abrieron con `open()` o con `openat()`. Por tanto, si le pides a un desarrollador que, mientras escribe el código de la aplicación, elabore manualmente un perfil seccomp adecuado, es improbable que obtengas una respuesta afirmativa.

La automatización es el camino a seguir: la idea es usar una herramienta para registrar el conjunto de llamadas al sistema de una aplicación. Al principio, los perfiles seccomp solían recogerse usando `strace` para recopilar el conjunto de llamadas al sistema invocadas por la aplicación. (Por ejemplo, consulta este artículo de Jess Frazelle, que desarrolló el perfil seccomp predeterminado para Docker: [«Cómo usar los nuevos perfiles seccomp de Docker»](https://blog.jessfraz.com/post/how-to-use-new-docker-seccomp-profiles)). En la era nativa de la nube, eso no es una buena solución, porque no hay una forma sencilla de apuntar strace a un contenedor concreto o a un pod de Kubernetes. Poder generar el perfil en formato JSON (que Kubernetes y los entornos de ejecución de contenedores compatibles con OCI pueden aceptar como entrada), en lugar de solo una lista de llamadas al sistema, sería mucho más útil. Hay varias herramientas que pueden hacer esto y que usan eBPF para recopilar información sobre todas las llamadas al sistema invocadas:

- [Inspektor Gadget](https://www.inspektor-gadget.io/) incluye un analizador seccomp que te permite generar perfiles seccomp personalizados para contenedores en pods de Kubernetes. (La documentación del analizador seccomp de Inspektor Gadget es más bien árida, pero [el resumen en vídeo de Jose Blanquicet se entiende más fácilmente](https://www.youtube.com/watch?v=K-mEyso42Ag)).
- Red Hat creó un analizador seccomp en forma de [gancho de entorno de ejecución OCI (OCI runtime hook)](https://github.com/containers/oci-seccomp-bpf-hook).

Al usar estos analizadores, necesitas ejecutar la aplicación durante un tiempo arbitrario para generar un perfil que contenga la lista completa de llamadas al sistema que puede invocar legítimamente. Como se ha mencionado antes en este capítulo, esa lista debe incluir las rutas de error. Si tu aplicación no puede funcionar con normalidad en condiciones de error porque se bloqueó una llamada al sistema que necesitaba invocar, eso puede acarrear problemas mayores. Como el nivel de abstracción que maneja un perfil seccomp es inferior al que suele resultarle familiar a la mayoría de los desarrolladores, es difícil revisar manualmente si cubre todos los casos correctos.

Tomando como ejemplo el gancho de entorno de ejecución OCI, un programa eBPF se [adjunta al punto de trazado bruto `syscall_enter`](https://github.com/containers/oci-seccomp-bpf-hook/blob/c378484c2917e4273ed859644cf0fe3754400624/ebpf.go#L58) y mantiene un mapa eBPF para realizar el seguimiento de [qué llamadas al sistema se han observado](https://github.com/containers/oci-seccomp-bpf-hook/blob/c378484c2917e4273ed859644cf0fe3754400624/ebpf.go#L41). La parte del espacio de usuario de esta herramienta está escrita en Go y usa la biblioteca [iovisor/gobpf](https://github.com/iovisor/gobpf). (En el capítulo 10 hablaré de esa biblioteca y de otras bibliotecas de Golang para eBPF).

Las siguientes son las [líneas de código](https://github.com/containers/oci-seccomp-bpf-hook/blob/7f40ff45a29d8ce1d96076e770edf1c62e6eb137/oci-seccomp-bpf-hook.go#L222) del gancho de entorno de ejecución OCI que carga el programa eBPF en el núcleo y lo adjunta al punto de trazado (por brevedad se han omitido algunas líneas):

```go
// Esta línea hace algo muy interesante: sustituye la variable $PARENT_PID del código fuente de eBPF por un ID de proceso numérico. Es un patrón habitual que indica que la herramienta cargará un programa de eBPF independiente para cada proceso inspeccionado.
src := strings.Replace(source, "$PARENT_PID", strconv.Itoa(pid), -1)
m := bcc.NewModule(src, []string{})
defer m.Close()
...
// Aquí se carga en el núcleo un programa de eBPF llamado enter_trace.
enterTrace, err := m.LoadTracepoint("enter_trace")
...
// El programa enter_trace se adjunta al punto de trazado raw_syscalls:sys_enter. Es el punto de trazado que se encuentra en la entrada de cualquier llamada al sistema, el que ya viste en el ejemplo anterior. Cada vez que cualquier código en espacio de usuario hace una llamada al sistema, se activa este punto de trazado.
if err := m.AttachTracepoint("raw_syscalls:sys_enter", enterTrace); err != nil
{
    return fmt.Errorf("error attaching to tracepoint: %v", err)
}
```

Estos analizadores usan código eBPF adjunto a `sys_enter` para seguir el conjunto de llamadas al sistema usadas y generar perfiles seccomp, para usarlos junto con seccomp, que es quien se encarga del trabajo real de aplicar el perfil. La siguiente clase de herramientas eBPF que consideraremos también se adjunta a `sys_enter`, pero usa las llamadas al sistema para seguir el comportamiento de una aplicación y compararlo con una política de seguridad.

### Herramientas de seguridad con seguimiento de llamadas al sistema (Syscall-Tracking Security Tools)

La herramienta de seguridad con seguimiento de llamadas al sistema más conocida es el proyecto de la CNCF [Falco](https://falco.org/), que proporciona alertas de seguridad. Por defecto, Falco se instala como módulo del núcleo, pero también existe una versión eBPF. El usuario puede definir [reglas](https://falco.org/docs/rules/) para determinar qué eventos están relacionados con la seguridad y, cuando se produce un evento que no se ajusta a la política definida en las reglas, Falco puede generar alertas en diversos formatos.

Tanto el controlador de módulo del núcleo como el controlador basado en eBPF se adjuntan a las llamadas al sistema. Si examinas el [programa eBPF de Falco en GitHub](https://github.com/falcosecurity/libs/blob/master/driver/bpf/probe.c), verás líneas como las siguientes, que adjuntan las sondas a los puntos de entrada y salida de las llamadas al sistema brutas (y a otros eventos, como los fallos de página):

```c
BPF_PROBE("raw_syscalls/", sys_enter, sys_enter_args)

BPF_PROBE("raw_syscalls/", sys_exit, sys_exit_args)
```

Como los programas eBPF pueden cargarse dinámicamente y pueden detectar eventos desencadenados por procesos que ya existen, herramientas como Falco pueden aplicar una política a cargas de trabajo de aplicaciones que ya están en ejecución. El usuario puede modificar el conjunto de reglas aplicado sin modificar la aplicación ni su configuración. Esto contrasta marcadamente con los perfiles seccomp, que deben aplicarse al arrancar el proceso de la aplicación.

Por desgracia, estas herramientas de seguridad que usan el punto de entrada de las llamadas al sistema tienen un problema: el problema TOCTOU (Time Of Check to Time Of Use, tiempo entre la comprobación y el uso).

Cuando un programa eBPF se activa en el punto de entrada de una llamada al sistema, puede acceder a los parámetros que el espacio de usuario pasa a esa llamada al sistema. Si esos parámetros son punteros, el núcleo necesita copiar los datos señalados a sus propias estructuras de datos antes de operar sobre ellos. Como muestra la Figura 9-2, después de que el programa eBPF compruebe los datos y antes de que el núcleo copie los datos, un atacante tiene la oportunidad de modificar esos datos. Por tanto, los datos con los que se ejecuta la llamada al sistema pueden diferir de los datos capturados por el programa eBPF. (Rex Guo y Junyuan Zeng hablaron en la DEFCON 29, en su charla titulada ["Phantom Attack: Evading System Call Monitoring"](https://media.defcon.org/DEF%20CON%2029/DEF%20CON%2029%20presentations/Rex%20Guo%20Junyuan%20Zeng%20-%20Phantom%20Attack%20-%20%20Evading%20System%20Call%20Monitoring.pdf), de cómo explotar esta ventana: Leo Di Donato y KP Singh describieron con más detalle su impacto en Falco en su charla titulada ["LSM BPF Change Everything"](https://www.youtube.com/watch?v=l8jZ-8uLdVU&feature=youtu.be)).

![](./figure-9-2.jpg)

_Figura 9-2. Un atacante puede cambiar los parámetros de una llamada al sistema antes de que el núcleo acceda a ellos_

Si no fuera porque en seccomp-bpf no se permite que los programas desreferencien punteros del espacio de usuario, por lo que ni siquiera es posible comprobar los datos, la misma ventana de ataque se aplicaría también a seccomp-bpf.

El problema TOCTOU sí se aplica a seccomp_unotify, un modo de seccomp añadido recientemente que informa de las infracciones al espacio de usuario. El [manual de seccomp_unotify](https://man7.org/linux/man-pages/man2/seccomp_unotify.2.html#NOTES) afirma explícitamente: «¡Por tanto, debería quedar absolutamente claro que el mecanismo de notificación al espacio de usuario de seccomp *no puede* usarse para aplicar una política de seguridad!».

El punto de entrada de las llamadas al sistema puede resultar muy práctico con fines de observabilidad, pero para herramientas de seguridad estrictas no es suficiente.

La herramienta [Sysmon for Linux](https://github.com/Sysinternals/SysmonForLinux) resuelve el problema de la ventana TOCTOU adjuntándose a los puntos de entrada y salida de las llamadas al sistema. Una vez completada la llamada, examina las estructuras de datos del núcleo para obtener una vista precisa. Por ejemplo, si una llamada al sistema devuelve un descriptor de fichero, el programa eBPF adjunto a la salida puede obtener la información correcta sobre el objeto que representa el descriptor de fichero mirando la tabla de descriptores de fichero del proceso correspondiente. Aunque este método puede registrar con precisión la actividad relacionada con la seguridad, no puede impedir que se produzca la operación, porque cuando se hace la comprobación la llamada al sistema ya se ha completado.

Para garantizar que la información comprobada coincida con la información que ejecuta el núcleo, el programa eBPF debería adjuntarse a eventos que se produzcan después de que los parámetros se hayan copiado a la memoria del núcleo. Por desgracia, como el código de las llamadas al sistema trata los datos de formas distintas, no hay un único lugar común en el núcleo para hacer este trabajo. Sin embargo, hay una interfaz bien definida para adjuntar programas eBPF de forma segura: la API de módulos de seguridad de Linux (LSM, Linux Security Modules). Esto requiere una funcionalidad de eBPF relativamente nueva: BPF LSM.

## BPF LSM

La interfaz LSM proporciona un conjunto de ganchos, cada uno de los cuales se activa justo antes de que el núcleo vaya a operar sobre estructuras de datos del núcleo. La función invocada por el gancho puede decidir si se permite que la operación continúe. Al principio, esa interfaz se proporcionó para permitir implementar herramientas de seguridad en forma de módulos del núcleo; BPF LSM la amplía para que los programas eBPF puedan adjuntarse a los mismos puntos de adjunción, como muestra la Figura 9-3.

![](./figure-9-3.jpg)

_Figura 9-3. Con LSM BPF, los programas eBPF pueden ser activados por eventos de ganchos LSM_

En el [código fuente del núcleo](https://elixir.bootlin.com/linux/latest/source/include/linux/lsm_hooks.h) se documentan cientos de ganchos LSM. Cabe señalar que no hay una correspondencia biunívoca entre llamadas al sistema y ganchos LSM, pero si una llamada al sistema tiene potencial para hacer algo interesante desde el punto de vista de la seguridad, atender esa llamada al sistema activará uno o más ganchos.

Este es un ejemplo sencillo de programa eBPF adjunto a un gancho LSM. Este ejemplo se invoca durante el procesamiento del comando `chmod` («chmod» significa «cambiar modos (change modes)» y se usa principalmente para cambiar los permisos de acceso de un fichero):

```c
SEC("lsm/path_chmod")
int BPF_PROG(path_chmod, const struct path *path, umode_t mode)
{
    bpf_printk("Change mode of file name %s\n", path->dentry->d_iname);
    return 0;
}
```

Este ejemplo solo sigue de forma sencilla el nombre del fichero y siempre devuelve 0, pero puedes imaginarte que una implementación real usaría los parámetros para decidir si se permite ese cambio de modo. Si el valor devuelto es distinto de cero, no se permite realizar ese cambio, por lo que el núcleo no continúa ejecutándolo. Cabe destacar que realizar la comprobación de la política por completo dentro del núcleo, como en este caso, tiene un rendimiento muy alto.

El parámetro `path` de `BPF_PROG()` es la estructura de datos del núcleo que representa el fichero, mientras que el parámetro `mode` es el nuevo valor de modo esperado. Puedes ver el nombre del fichero al que se accede en el campo `path->dentry->d_iname`.

BPF LSM se añadió en la versión 5.7 del núcleo, lo que significa que (al menos en el momento de redactar este texto) muchas distribuciones de Linux compatibles todavía no pueden usarlo, pero espero que en los próximos años muchos proveedores desarrollen herramientas de seguridad que utilicen esa interfaz. Antes de que BPF LSM se use ampliamente, existe otro método viable, que es el que utilizan los desarrolladores de Cilium Tetragon.

## Cilium Tetragon

[Tetragon](https://github.com/cilium/tetragon) forma parte del proyecto Cilium (que también forma parte de la CNCF). El enfoque de Tetragon consiste en construir un marco para adjuntar programas eBPF a cualquier función del núcleo Linux, en lugar de adjuntarlos a ganchos de la API LSM.

Tetragon está diseñado para entornos Kubernetes y el proyecto define un tipo de recurso personalizado de Kubernetes llamado _TracingPolicy_. Se usa para definir un conjunto de eventos a los que debe adjuntarse el programa eBPF, las condiciones que el código eBPF necesita comprobar y las acciones que deben llevarse a cabo cuando se cumple una condición. A continuación se muestra un extracto de un ejemplo de TracingPolicy:

```
spec:
    kprobes:
    - call: "fd_install"
...
        matchArgs:
        - index: 1
            operator: "Prefix"
            values:
            - "/etc/"
...
```

Esa política define un conjunto de kprobes para adjuntar programas, siendo el primero la función del núcleo fd_install. Se trata de una función interna del núcleo. Vamos a explorar por qué se adjunta a una función así.

### Adjunción a funciones internas del núcleo

La interfaz de llamadas al sistema y la interfaz LSM están definidas en el núcleo Linux como interfaces estables; es decir, no cambiarán de una forma incompatible con versiones anteriores. Si hoy escribes código que usa funciones de esas interfaces, seguirán funcionando en futuras versiones del núcleo. En los 30 millones de líneas de código que componen el núcleo Linux, esas interfaces representan solo una pequeña parte. Parte del código de estos repositorios es código estable de facto, aunque no se haya declarado oficialmente estable; hace mucho tiempo que no cambia y es improbable que cambie en el futuro.

Escribir programas eBPF adjuntos a funciones del núcleo que todavía no son oficialmente estables es totalmente razonable, porque es muy probable que esos programas sigan funcionando durante un periodo considerable en el futuro. Además, dado que las nuevas versiones del núcleo suelen tardar años en implantarse ampliamente, es seguro que hay tiempo suficiente para resolver cualquier problema de incompatibilidad que pueda surgir.

Entre los colaboradores de Tetragon hay muchos desarrolladores del núcleo, que utilizan su conocimiento de la estructura interna del núcleo para determinar algunos buenos lugares desde el punto de vista de la seguridad donde adjuntar programas eBPF con fines de seguridad útiles. Varias de las [definiciones de ejemplo de TracingPolicy](https://github.com/cilium/tetragon/tree/main/crds/examples) aprovechan ese conocimiento. Los eventos de seguridad que supervisan esos ejemplos incluyen operaciones sobre ficheros, actividad de red, ejecución de programas y cambios de permisos: todo cosas que un actor malicioso haría en un ataque.

Volvamos a mirar el ejemplo de definición de política adjunta a fd_install. fd significa «descriptor de fichero» y [un comentario en el código fuente de esa función](https://elixir.bootlin.com/linux/latest/source/fs/file.c#L587) nos dice que la función «instala un puntero a fichero en el array de fd». Eso ocurre cuando se abre un fichero, y la función se invoca después de rellenar las estructuras de datos del fichero en el núcleo. Este es un lugar seguro para comprobar el nombre del fichero: en el ejemplo de TracingPolicy anterior, solo los nombres de fichero que empiezan por "/etc/" llaman la atención.

Al igual que con los programas BPF LSM, los programas eBPF de Tetragon también pueden acceder a información de contexto, lo que les permite tomar decisiones de seguridad por completo dentro del núcleo. A diferencia de informar al espacio de usuario de todos los eventos de un tipo concreto, los eventos relacionados con la seguridad pueden filtrarse en el núcleo, y solo se informa al espacio de usuario de los eventos que quedan fuera de la política.

### Seguridad preventiva

La mayoría de las herramientas de seguridad basadas en eBPF usan programas eBPF para detectar eventos maliciosos, que notifican a una aplicación del espacio de usuario, y esa aplicación puede entonces actuar. Como puedes ver en la Figura 9-4, cualquier operación que ejecute la aplicación del espacio de usuario se produce de forma asíncrona y, para entonces, puede que ya sea demasiado tarde: quizá los datos ya se hayan filtrado o quizá el atacante ya haya persistido código malicioso en el disco.

![](./figure-9-4.jpg)

_Figura 9-4. La notificación asíncrona del núcleo al espacio de usuario permite que el ataque continúe durante un tiempo_

En las versiones 5.3 y posteriores del núcleo, hay una función auxiliar BPF llamada `bpf_send_signal()`. Tetragon usa esta funcionalidad para lograr seguridad preventiva. Si una política define una operación Sigkill, cualquier evento coincidente hará que el código eBPF de Tetragon genere una señal SIGKILL, que termina el proceso que intenta realizar la operación fuera de la política. Como muestra la Figura 9-5, esto ocurre de forma síncrona; es decir, se impedirá que la actividad que el núcleo está ejecutando y que el código eBPF ha determinado que está fuera de la política llegue a completarse.

![](./figure-9-5.jpg)

_Figura 9-5. Tetragon mata de forma síncrona los procesos maliciosos enviando una señal SIGKILL desde el núcleo_

La política Sigkill debe usarse con cuidado, porque una política mal configurada puede provocar la terminación innecesaria de aplicaciones, pero es una funcionalidad muy potente de eBPF con fines de seguridad. Al principio, puedes ejecutarla en modo «auditoría (audit)», que genera eventos de seguridad pero no aplica la imposición de SIGKILL hasta que estés seguro de que la política no romperá nada.

Si quieres saber más sobre el uso de Cilium Tetragon para detectar eventos de seguridad, el informe titulado ["Security Observability with eBPF "](https://www.oreilly.com/library/view/security-observability-with/9781492096719/), escrito por Natália Réka Ivánkó y Jed Salazar, te proporcionará información más detallada.

## Seguridad de red

El capítulo 8 habló de cómo utilizar eBPF de forma eficaz para aplicar mecanismos de seguridad de red. En resumen:

- Los cortafuegos y la protección frente a DDoS encajan muy bien con programas eBPF adjuntos temprano en la ruta de entrada de los paquetes de red. Como los programas XDP tienen la posibilidad de descargarse en el hardware, ¡incluso es posible que los paquetes maliciosos nunca lleguen a la CPU!
- Para aplicar políticas de red más complejas, como las políticas de Kubernetes que determinan qué servicios pueden comunicarse entre sí, si se determina que un paquete no se ajusta a la política, los programas eBPF adjuntos en diversos puntos de la pila de protocolos de red pueden descartar esos paquetes.

Las herramientas de seguridad de red suelen usarse en modo preventivo, descartando paquetes, y no limitándose a auditar la actividad maliciosa. Esto se debe a que los malos tienen fácil lanzar ataques relacionados con la red; si le das a un dispositivo una dirección IP pública expuesta a Internet, no tardarás en ver tráfico sospechoso, por lo que las empresas tienen que usar medidas preventivas.

En cambio, muchas empresas usan herramientas de detección de intrusiones en modo de auditoría y confían en la informática forense para determinar si un evento sospechoso es realmente malicioso y qué medidas correctivas hay que tomar. Si una herramienta de seguridad es demasiado rígida y tiende a detectar falsos positivos, no es de extrañar que necesite ejecutarse en modo de auditoría y no en modo preventivo. Creo que eBPF puede hacer que las herramientas de seguridad sean más complejas, con un control más preciso y exacto. Igual que hoy consideramos que los cortafuegos ya son suficientemente precisos en modo preventivo, veremos cada vez más herramientas preventivas que actúen sobre otros eventos no relacionados con la red. Esto podría incluir incluso empaquetar controles basados en eBPF como parte de un producto de aplicación, para que pueda proporcionar su propia seguridad en tiempo de ejecución.

## Resumen

En este capítulo has aprendido cómo ha evolucionado la aplicación de eBPF en el ámbito de la seguridad, desde la comprobación de bajo nivel de las llamadas al sistema hasta usos más complejos, como programas eBPF para la comprobación de políticas de seguridad, el filtrado de eventos del núcleo y la ejecución en tiempo de ejecución.

Sigue habiendo mucho trabajo de desarrollo positivo en el uso de eBPF con fines de seguridad. Creo que en los próximos años veremos cómo las herramientas de este ámbito siguen evolucionando y se adoptan y aplican ampliamente.
