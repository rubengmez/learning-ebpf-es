# Capítulo 1. ¿Qué es eBPF y por qué es importante?

eBPF es una tecnología revolucionaria del núcleo que permite a los desarrolladores escribir código personalizado y cargarlo dinámicamente en el núcleo, cambiando así el comportamiento del núcleo. (Si no te sientes muy seguro con el concepto de núcleo, no te preocupes: lo presentaremos más adelante en este capítulo.)

Esta tecnología ha hecho posible una nueva generación de herramientas de redes de alto rendimiento, observabilidad y seguridad. Como verás, si quieres usar estas herramientas basadas en eBPF para instrumentar aplicaciones, no necesitas modificar ni reconfigurar las aplicaciones de ninguna manera, gracias a la posición privilegiada de eBPF en el núcleo.

Algunas de las cosas que puedes hacer con eBPF incluyen, entre otras:

- Trazado del rendimiento de casi cualquier aspecto del sistema
- Redes de alto rendimiento con visibilidad incorporada
- Detectar y (opcionalmente) bloquear actividad maliciosa

Empecemos por el Berkeley Packet Filter, con un breve repaso de la historia de eBPF.

## El origen de eBPF: Berkeley Packet Filter

Lo que hoy llamamos «eBPF» se originó en el BSD Packet Filter, descrito por primera vez por Steven McCanne y Van Jacobson, del Laboratorio Nacional Lawrence Berkeley, en un artículo de 1993[^1]. Dicho artículo hablaba de una máquina pseudocódigo capaz de ejecutar filtros, programas utilizados para decidir si se acepta o se rechaza un paquete de red. Estos programas estaban escritos con el conjunto de instrucciones BPF, un conjunto de instrucciones genéricas de 32 bits muy parecido al lenguaje ensamblador. Este es un ejemplo tomado directamente de dicho artículo:

```
ldh [12]
jeq #ETHERTYPE IP, L1, L2
L1: ret #TRUE
L2: ret #0
```

Este breve código filtra los paquetes que no son del Internet Protocol (protocolo de Internet, IP). La entrada de este filtro es un paquete Ethernet, y la primera instrucción (`ldh`) carga un valor de 2 bytes a partir del byte 12 de dicho paquete. La instrucción siguiente (`jeq`) compara ese valor con el valor que representa un paquete IP. Si coincide, se ejecuta un salto a la instrucción marcada como `L1` y el paquete se acepta devolviendo un valor distinto de cero (identificado aquí como `#TRUE`). Si no coincide, el paquete no es un paquete IP y se rechaza devolviendo `0`.

Puedes imaginar (o consultar el artículo para encontrar ejemplos) filtros más complejos, programas que toman decisiones basándose en otros aspectos del paquete. Lo importante es que el autor de un filtro podía escribir sus propios programas personalizados para que se ejecutaran en el núcleo, y ahí reside precisamente la funcionalidad principal de eBPF.

BPF significa «Berkeley Packet Filter» y llegó a Linux por primera vez en 1997, en la versión 2.1.75 del núcleo[^2], para la herramienta tcpdump, como una forma eficiente de capturar paquetes.

Avancemos hasta 2012, cuando seccomp-bpf se introdujo en la versión 3.5 del núcleo. Esto permitió utilizar programas BPF para decidir si se permite a una aplicación en el espacio de usuario realizar una llamada al sistema. Exploraremos esto en detalle en el Capítulo 10. Este fue el primer paso en la evolución de BPF desde el estrecho ámbito del filtrado de paquetes hasta la plataforma general que es hoy. ¡A partir de entonces, el término «filtro de paquetes» del nombre empezó a tener cada vez menos sentido!

## De BPF a eBPF

A partir de la versión 3.18 del núcleo, en 2014, BPF evolucionó hasta convertirse en lo que llamamos «extended BPF» o «eBPF». Esto implicó varios cambios importantes:

- Para funcionar de forma más eficiente en máquinas de 64 bits, el conjunto de instrucciones BPF fue completamente rediseñado y el intérprete fue completamente reescrito.
- Se introdujeron los _mapas (maps)_ de eBPF, estructuras de datos a las que pueden acceder tanto los programas BPF como las aplicaciones en el espacio de usuario, lo que permite compartir información entre ellos. Conocerás los mapas en el Capítulo 2.
- Se añadió la llamada al sistema `bpf()` para que los programas en el espacio de usuario pudieran interactuar con los programas eBPF del núcleo. Leerás sobre esta llamada al sistema en el Capítulo 4.
- Se añadieron varias funciones auxiliares de BPF. Verás algunos ejemplos en el Capítulo 2 y aprenderás más detalles en el Capítulo 6.
- Se añadió el verificador de eBPF para garantizar que los programas eBPF puedan ejecutarse de forma segura. Esto se tratará en el Capítulo 6.

Estos cambios sentaron las bases de eBPF, ¡pero el desarrollo no se frenó ahí! Desde entonces, eBPF ha experimentado un desarrollo notable.

## La evolución de eBPF hacia los sistemas de producción

Desde 2005, ha existido en el núcleo de Linux una característica llamada _kprobes_ (sondas del núcleo), que permite establecer trampas (traps) en casi cualquier instrucción del código del núcleo. Los desarrolladores pueden escribir módulos del núcleo que adjuntan funciones a las kprobes, para depuración o para medir el rendimiento[^3].

En 2015 se añadió la capacidad de adjuntar programas eBPF a las kprobes, lo que abrió una revolución en la forma de trazar sistemas Linux. Al mismo tiempo, empezaron a añadirse ganchos (hooks) en la pila de protocolos de red del núcleo, lo que permitió a los programas eBPF gestionar más funcionalidades de red. En el Capítulo 8 exploraremos esto en detalle.

Para 2016, las herramientas basadas en eBPF ya se utilizaban en sistemas de producción. El trabajo de [Brendan Gregg](https://www.brendangregg.com/) en trazado en Netflix es ampliamente conocido en el ámbito de la infraestructura y las operaciones, y [dijo](https://www.brendangregg.com/blog/2016-03-05/linux-bpf-superpowers.html) que eBPF «trajo superpoderes a Linux». Ese mismo año se anunció el proyecto Cilium, el primer proyecto de red que utilizaba eBPF para sustituir toda la ruta de datos en entornos de contenedores.

Al año siguiente, Facebook (ahora Meta) publicó [Katran](https://github.com/facebookincubator/katran) como código abierto. Katran es un equilibrador de carga de capa 4 que satisfizo la necesidad de Facebook de una [solución altamente escalable y rápida](https://engineering.fb.com/2018/05/22/open-source/open-sourcing-katran-a-scalable-network-load-balancer/). Desde 2017, cada paquete que accede a [Facebook.com](http://facebook.com/) ha pasado por eBPF/XDP[^4]. Personalmente, ese año encendió mi entusiasmo por las posibilidades que ofrece esta tecnología, especialmente tras escuchar en DockerCon, en Austin, Texas, la [charla de Thomas Graf sobre eBPF y el proyecto Cilium](https://www.slideshare.net/slideshow/dockercon-2017-cilium-network-and-application-security-with-bpf-and-xdp/75142762).

En 2018, eBPF se convirtió en un subsistema independiente en el núcleo de Linux, con [Daniel Borkmann](http://borkmann.ch/), de Isovalent, y [Alexei Starovoitov](https://www.linkedin.cn/incareer/in/alexey1), de Meta, como mantenedores (más tarde se les unió [Andrii Nakryiko](https://nakryiko.com/), también de Meta). Ese mismo año se introdujo BPF Type Format (BTF), que hizo los programas eBPF más portables. Lo exploraremos en el Capítulo 5.

En 2020 se introdujo LSM BPF, que permite adjuntar programas eBPF a la interfaz del núcleo de los módulos de seguridad de Linux (Linux Security Module, LSM). Esto indicaba que el tercer uso principal de eBPF ya estaba establecido: además de las redes y la observabilidad, eBPF también se había convertido en una excelente plataforma para herramientas de seguridad.

A lo largo de los años, gracias a las contribuciones de más de 300 desarrolladores del núcleo y de numerosas herramientas relacionadas en el espacio de usuario (como `bpftool`, que se presentará en el Capítulo 3), compiladores y bibliotecas de lenguajes de programación, la funcionalidad de eBPF ha mejorado notablemente. Los programas estaban antes limitados a 4.096 instrucciones, pero hoy ese límite ha aumentado hasta 1 millón de instrucciones verificadas[^5] y, gracias al soporte de las llamadas a cola (tail calls) y de las llamadas a funciones (que verás en los Capítulos 2 y 3), ese límite en la práctica ha dejado de ser importante.

> [!NOTE]
>
> Para profundizar en la historia de eBPF, lo mejor es consultar a los mantenedores que han trabajado en ella desde el principio.
>
> Alexei Starovoitov pronunció una charla fascinante sobre la trayectoria de BPF desde sus orígenes en las redes definidas por software (SDN), [«El desarrollo de BPF desde sus orígenes en las redes definidas por software (SDN)»](https://www.youtube.com/watch?v=DAvZH13725I). En esa charla habló de la estrategia para que los primeros parches de eBPF fueran aceptados en el núcleo y reveló que el cumpleaños oficial de eBPF es el 26 de septiembre de 2014, fecha que marcó la aceptación del primer conjunto de parches, que incluía el verificador, la llamada al sistema BPF y los mapas.
>
> Daniel Borkmann también ha hablado de la historia de BPF y de su evolución para soportar funciones de red y de trazado. Te recomiendo encarecidamente su charla [«eBPF y Kubernetes: pequeños ayudantes para escalar microservicios»](https://www.youtube.com/watch?v=99jUcLt3rSk), llena de información interesante.

## Un nombre difícil

El ámbito de aplicación de eBPF ya ha superado ampliamente el filtrado de paquetes, así que esta abreviatura ha perdido esencialmente su significado y se ha convertido en un término por sí misma. Dado que los núcleos de Linux ampliamente utilizados en la actualidad soportan la parte «extended», los términos eBPF y BPF suelen usarse indistintamente. En el código fuente del núcleo y en la programación con eBPF, el término habitual es BPF. Por ejemplo, como veremos en el Capítulo 4, la llamada al sistema para interactuar con eBPF es `bpf()`, las funciones auxiliares empiezan por `bpf_`, y los distintos tipos de programas (e)BPF se identifican con nombres que empiezan por `BPF_PROG_TYPE`. Fuera de la comunidad del núcleo, el nombre «eBPF» parece haberse extendido ampliamente, por ejemplo en el sitio web de la comunidad [ebpf.io](https://ebpf.io) y en el nombre de la [Fundación eBPF](http://ebpf.foundation).

El ámbito de aplicación de eBPF ha superado ampliamente el filtrado de paquetes, hasta el punto de que hoy esta abreviatura carece básicamente de significado práctico y se ha convertido en un término por sí misma. Además, dado que los núcleos de Linux ampliamente utilizados en la actualidad soportan la parte «extendida (extended)», los términos _eBPF_ y _BPF_ son básicamente intercambiables. En el código fuente del núcleo y en la programación con eBPF, el término habitual es _BPF_. Por ejemplo, como veremos en el Capítulo 4, la llamada al sistema para interactuar con eBPF es `bpf()`, las funciones auxiliares empiezan por `bpf_` y los distintos tipos de programas (e)BPF se identifican con nombres que empiezan por `BPF_PROG_TYPE`. Fuera de la comunidad del núcleo, el nombre «eBPF» parece haberse consolidado, por ejemplo en el sitio web de la comunidad [ebpf.io](https://ebpf.io/) y en el nombre de la [Fundación eBPF](https://ebpf.foundation/).

## El núcleo de Linux

Para comprender eBPF, necesitas conocer en profundidad la diferencia entre el espacio del núcleo y el espacio de usuario en Linux. Hablé de esto en mi informe «¿Qué es eBPF? (What Is eBPF?)»[^6] y he adaptado parte de aquel contenido para formar los próximos párrafos.

El núcleo de Linux es la capa de software situada entre las aplicaciones y el hardware en el que se ejecutan. Las aplicaciones se ejecutan en una capa sin privilegios llamada *espacio de usuario (user space)* y no pueden acceder directamente al hardware. En su lugar, las aplicaciones utilizan la interfaz de llamadas al sistema (syscall) para pedir al núcleo que realice operaciones en su nombre. El acceso al hardware puede implicar leer y escribir ficheros, enviar o recibir tráfico de red, e incluso simplemente acceder a la memoria. El núcleo también se encarga de coordinar los procesos concurrentes, lo que permite que muchas aplicaciones se ejecuten simultáneamente. Como se muestra en la Figura 1-1.

Como desarrolladores de aplicaciones, normalmente no utilizamos directamente la interfaz de llamadas al sistema, porque los lenguajes de programación nos proporcionan abstracciones de nivel superior y bibliotecas estándar más fáciles de programar. Por lo tanto, mucha gente desconoce la enorme cantidad de trabajo que el núcleo realiza mientras se ejecutan nuestros programas. Si quieres saber con qué frecuencia se invoca al núcleo, puedes utilizar la herramienta `strace` para mostrar todas las llamadas al sistema que realiza una aplicación.

![Figura 1-1. Las aplicaciones en el espacio de usuario envían solicitudes al núcleo a través de la interfaz de llamadas al sistema](figure-1-1.jpg)

_Figura 1-1. Las aplicaciones en el espacio de usuario envían solicitudes al núcleo a través de la interfaz de llamadas al sistema_

Este es un ejemplo en el que se utiliza el comando cat para mostrar la palabra «hello» en la pantalla, algo que implicó más de 100 llamadas al sistema:

![Texto alternativo](code-1-1.png)

Como las aplicaciones dependen en gran medida del núcleo, si somos capaces de observar la interacción de una aplicación con el núcleo, podemos obtener mucha información sobre el comportamiento de la aplicación. Con eBPF podemos añadir puntos de instrumentación en el núcleo para obtener observabilidad.

Por ejemplo, si pudieras interceptar la llamada al sistema que abre un fichero, podrías ver exactamente a qué ficheros accedía cualquier aplicación. Pero ¿cómo se puede interceptar? Pensemos en qué implicaría modificar el núcleo, añadir código nuevo y crear algún tipo de salida cada vez que se llama a esa llamada al sistema.

## Añadir nueva funcionalidad al núcleo

El núcleo de Linux es muy complejo y, en el momento de redactar este texto, tiene aproximadamente 30 millones de líneas de código[^7]. Cambiar cualquier base de código requiere cierto conocimiento previo del código existente, así que, a menos que ya seas desarrollador del núcleo, esto puede ser un desafío.

Además, si quieres aportar tus cambios al código principal (upstream), te enfrentarás a algo más que desafíos técnicos. Linux es un sistema operativo de propósito general utilizado en diversos entornos y situaciones. Esto significa que, si quieres que tus cambios formen parte de una versión oficial de Linux, no basta con escribir código. Ese código debe ser aceptado por la comunidad (más concretamente, por el creador de Linux, Linus Torvalds, y por los desarrolladores principales), convencida de que el cambio beneficia a todo el mundo. Esto no es algo que deba darse por sentado: solo se acepta un tercio de los parches del núcleo presentados[^8].

Supongamos que has encontrado un buen enfoque técnico para interceptar la llamada al sistema que abre un fichero. Tras meses de debate y de trabajo intensivo de desarrollo, supongamos que tus cambios son aceptados en el núcleo. ¡Excelente! Pero ¿cuándo llegará ese cambio a las máquinas de todo el mundo?

El núcleo de Linux publica una nueva versión cada dos o tres meses, pero incluso si un cambio se incluye en una de esas versiones, aún falta tiempo para que esté disponible en los entornos de producción de la mayoría de la gente. Esto se debe a que la mayoría no utiliza directamente el núcleo de Linux: utilizamos distribuciones de Linux como Debian, Red Hat, Alpine y Ubuntu, que empaquetan el núcleo de Linux junto con muchos otros componentes. Es muy probable que descubras que tu distribución preferida utiliza una versión del núcleo de hace varios años.

Por ejemplo, muchos usuarios empresariales utilizan Red Hat Enterprise Linux (RHEL). En el momento de redactar este texto, la versión actual es RHEL 8.5, publicada en noviembre de 2021, que utiliza la versión 4.18 del núcleo de Linux, publicada en agosto de 2018.

Como muestra la viñeta de la Figura 1-2, hacen falta años desde la fase de idea hasta incorporar una nueva funcionalidad al núcleo de Linux en producción[^9].

![Figura 1-2. Añadir funcionalidad al núcleo (ilustración de Vadim Shchekoldin, de Isovalent)](figure-1-2.jpg)

_Figura 1-2. Añadir funcionalidad al núcleo (ilustración de Vadim Shchekoldin, de Isovalent)_

## Módulos del núcleo

Si no quieres esperar años para que tus cambios se incorporen al núcleo, existe otra opción. El núcleo de Linux está diseñado para aceptar módulos del núcleo (Kernel Modules), que pueden cargarse y descargarse bajo demanda. Si quieres cambiar o ampliar el comportamiento del núcleo, escribir un módulo es sin duda una vía. Los módulos del núcleo pueden distribuirse independientemente de la versión oficial del núcleo de Linux, por lo que no es necesario que sean aceptados en la base de código principal upstream.

Aquí el mayor desafío es que sigue siendo programación completa del núcleo. Los usuarios siempre han sido muy cautelosos con el uso de módulos del núcleo, por una razón muy sencilla: si el código del núcleo falla, falla toda la máquina y todos los programas que se ejecutan en ella. ¿Cómo puede estar seguro el usuario de que un módulo del núcleo es seguro?

«Ejecutarse de forma segura» no significa únicamente que no falle: el usuario también quiere saber que el módulo del núcleo es fiable en materia de seguridad. ¿Contiene vulnerabilidades que un atacante pueda explotar? ¿Confiamos en que el autor del módulo no haya introducido código malicioso? Como el núcleo es código privilegiado, puede acceder a todo lo que hay en la máquina, incluidos todos los datos, por lo que el código malicioso en el núcleo sería un problema grave. Esto también se aplica a los módulos del núcleo.

La seguridad del núcleo es una razón importante por la que las distribuciones de Linux tardan tanto en introducir nuevas versiones. Si otras personas ejecutan una determinada versión del núcleo durante meses o años en diversas situaciones, es probable que eso ya haya descartado la existencia de problemas. Los mantenedores de las distribuciones pueden estar relativamente seguros de que el núcleo que proporcionan a los usuarios y clientes está *endurecido (hardened)*, es decir, se ejecuta de forma segura.

eBPF ofrece un enfoque de seguridad muy distinto: el _verificador de eBPF (eBPF verifier)_, que garantiza que solo se carguen programas eBPF que se ejecuten de forma segura: no provocará el fallo de la máquina ni un bucle infinito, ni permitirá que se filtren datos. Trataremos el proceso de verificación con más detalle en el Capítulo 6.

## Carga dinámica de programas eBPF

Los programas eBPF pueden cargarse dinámicamente en el núcleo y eliminarse de él. Una vez adjuntados a un evento, se activan cada vez que algo desencadena ese evento. Por ejemplo, si adjuntas un programa a la llamada al sistema que abre un fichero, el programa se activará siempre que cualquier proceso intente abrir un fichero. Da igual que ese proceso estuviera ya en ejecución cuando se cargó el programa o que empezara después. Esto supone una enorme ventaja frente a la necesidad de reiniciar la máquina tras actualizar el núcleo para utilizar nuevas funcionalidades.

Esto nos lleva a una enorme ventaja de las herramientas de observabilidad o de seguridad que utilizan eBPF: pueden obtener visibilidad inmediata sobre toda la actividad de la máquina. En un entorno con contenedores, esto incluye todos los procesos que se ejecutan dentro de esos contenedores y los procesos del anfitrión. Más adelante en este capítulo profundizaré en las implicaciones que esto tiene para los despliegues nativos de la nube.

Además, como muestra la Figura 1-3, con eBPF se pueden crear nuevas funcionalidades del núcleo muy rápidamente, sin que cada usuario de Linux tenga que aceptar el mismo cambio.

![Figura 1-3. Usar eBPF para añadir funcionalidad al núcleo (ilustración de Vadim Shchekoldin, de Isovalent)](figure-1-3.jpg)

_Figura 1-3. Usar eBPF para añadir funcionalidad al núcleo (ilustración de Vadim Shchekoldin, de Isovalent)_

## Alto rendimiento de los programas eBPF

Los programas eBPF son una forma muy eficiente de añadir puntos de instrumentación. Una vez cargados y compilados JIT (JIT-compiled) (como verás en el Capítulo 3), el programa se ejecuta en la CPU como instrucciones nativas de máquina. Además, al procesar un evento, no es necesario hacer la transición entre el núcleo y el espacio de usuario (una operación costosa).

El artículo de 2018 que describe eXpress Data Path (XDP)[^10] incluía algunos ejemplos de las mejoras de rendimiento que eBPF logra en las redes. Por ejemplo, en comparación con la implementación habitual del núcleo de Linux, implementar el enrutamiento en XDP puede «mejorar el rendimiento 2,5 veces» y, en el equilibrio de carga, «XDP proporcionó una mejora del rendimiento 4,3 veces superior a la de IPVS».

Para el trazado del rendimiento y la observabilidad de seguridad, otra ventaja de eBPF es que los eventos relevantes pueden filtrarse en el núcleo antes de enviarlos al espacio de usuario, lo que reduce la sobrecarga. Al fin y al cabo, filtrar paquetes de red concretos era exactamente el propósito de la implementación original de BPF. Hoy, los programas eBPF pueden recopilar información sobre diversos eventos del sistema y utilizar filtros programables complejos y personalizados para enviar al espacio de usuario solo el subconjunto de información relevante.

## eBPF en entornos nativos de la nube

Hoy, muchas organizaciones eligen no ejecutar programas directamente en servidores para ejecutar aplicaciones. En su lugar, muchas organizaciones adoptan el enfoque nativo de la nube: contenedores, orquestadores como Kubernetes o ECS, o enfoques sin servidor como Lambda, las funciones en la nube, Fargate, etc. Estos métodos utilizan técnicas de automatización para elegir el servidor en el que se ejecuta cada carga de trabajo; en un entorno sin servidor, ni siquiera sabemos en qué servidor se ejecuta cada carga de trabajo.

Aun así, hay servidores implicados, y cada servidor (ya sea una máquina virtual o una máquina física sin virtualizar) ejecuta un núcleo. Si las aplicaciones se ejecutan en contenedores, cuando se ejecutan en la misma máquina (virtual), comparten el mismo núcleo. En un entorno Kubernetes, esto significa que todos los contenedores de todos los pods de un nodo determinado utilizan el mismo núcleo. Cuando instrumentamos ese núcleo con programas eBPF, todas las cargas de trabajo contenerizadas de ese nodo son visibles para esos programas eBPF, como muestra la Figura 1-4.

![Figura 1-4. Los programas eBPF en el núcleo pueden ver todas las aplicaciones que se ejecutan en un nodo Kubernetes](figure-1-4.jpg)

_Figura 1-4. Los programas eBPF en el núcleo pueden ver todas las aplicaciones que se ejecutan en un nodo Kubernetes_

La visibilidad sobre todos los procesos del nodo, sumada a la capacidad de cargar dinámicamente programas eBPF, aporta a las herramientas eBPF en la computación nativa de la nube unos auténticos superpoderes:

- No tenemos que cambiar las aplicaciones, ni siquiera tenemos que cambiar su configuración, para instrumentarlas con herramientas eBPF.
- Una vez que un programa eBPF se carga en el núcleo y se adjunta a un evento, puede empezar a observar procesos de aplicaciones que ya existían.

En comparación, el *modelo Sidecar* se ha utilizado para añadir a las aplicaciones Kubernetes funcionalidades como registro, trazado, seguridad y malla de servicios. En el método Sidecar, la herramienta de instrumentación se «inyecta» como un contenedor en cada pod de la aplicación. El proceso implica modificar el YAML que define el pod de la aplicación y añadir la definición del contenedor sidecar. Este método resulta más cómodo que añadir la herramienta de instrumentación al código fuente de la aplicación (antes de que apareciera el método Sidecar teníamos que hacerlo así; por ejemplo, incluir una biblioteca de registro en nuestras aplicaciones y llamar a esa biblioteca en los lugares adecuados del código). Sin embargo, el método Sidecar tiene algunos inconvenientes:

- Para añadir un Sidecar, hay que reiniciar el pod de la aplicación.
- Hay que modificar el YAML de la aplicación. Normalmente es un proceso automatizado, pero si algo sale mal, el Sidecar no se añadirá, y eso significa que el pod no podrá instrumentarse. Por ejemplo, un despliegue puede anotarse para indicar al controlador de admisión que añada el YAML del Sidecar al pod spec de este despliegue. Pero si el despliegue no está correctamente anotado, el Sidecar no se añadirá y, por lo tanto, la herramienta de instrumentación no tendrá visibilidad.
- Cuando un pod tiene varios contenedores, pueden alcanzar el estado listo en momentos distintos y su orden puede ser impredecible. Inyectar un Sidecar puede prolongar significativamente el tiempo de arranque del Pod y, lo que es peor, puede provocar condiciones de carrera u otros problemas de inestabilidad. Por ejemplo, la [documentación de Open Service Mesh](https://release-v1-1.docs.openservicemesh.io/docs/guides/troubleshooting/container_startup/) describe que el contenedor de la aplicación debe ser capaz de soportar que se descarte todo el tráfico antes de que el contenedor del proxy Envoy esté listo.
- Cuando las funciones de red (como la malla de servicios (service mesh)) se implementan como Sidecar, todo el tráfico que entra y sale del contenedor de la aplicación debe pasar por la pila de protocolos de red del núcleo para llegar al contenedor proxy de red, lo que aumenta la latencia del tráfico; como se muestra en la Figura 1-5. En el Capítulo 9 trataremos las formas de mejorar la eficiencia de la red con eBPF.

![Texto alternativo](figure-1-5.jpg)

_Figura 1-5. Ruta de paquetes de red del contenedor sidecar con el proxy de la malla de servicios_

Todos estos problemas son inherentes al modelo Sidecar. Por suerte, ahora que tenemos eBPF como plataforma, disponemos de un nuevo modelo que evita estos problemas. Además, como las herramientas basadas en eBPF pueden observar todo lo que sucede en la máquina (virtual), a un actor malicioso le resulta difícil eludir estas herramientas. Por ejemplo, si un atacante logra desplegar una aplicación de minería de criptomonedas en tu anfitrión, es posible que no despliegue en su aplicación de minería las herramientas Sidecar que utilizas en tus cargas de trabajo de aplicaciones. Supongamos que dependes de herramientas de seguridad basadas en Sidecar para impedir que las aplicaciones establezcan conexiones de red inesperadas; entonces, si el Sidecar no se inyecta, esa herramienta no podrá descubrir que la aplicación de minería se conecta a su pool de minería. En cambio, la seguridad de red basada en eBPF puede supervisar todo el tráfico del anfitrión, por lo que puede bloquear fácilmente ese comportamiento de minería de criptomonedas. En el Capítulo 8 volveremos a tratar la capacidad de descartar paquetes de red por motivos de seguridad.

## Resumen

Espero que este capítulo te haya permitido comprender por qué eBPF es una plataforma tan potente. Permite cambiar el comportamiento del núcleo y ofrece la flexibilidad de construir herramientas personalizadas o políticas a medida. Las herramientas basadas en eBPF pueden observar cualquier evento en el núcleo y, por lo tanto, observar todas las aplicaciones que se ejecutan en la máquina (virtual), estén o no contenerizadas. Los programas eBPF también pueden desplegarse dinámicamente, lo que permite cambiar el comportamiento en cualquier momento.

Hasta ahora hemos hablado de eBPF principalmente en el plano conceptual. En el próximo capítulo exploraremos con más detalle los componentes de las aplicaciones basadas en eBPF.

[^1]: Steven McCanne y Van Jacobson. [«The BSD Packet Filter: A New Architecture for User-level Packet Capture»](https://www.tcpdump.org/papers/bpf-usenix93.pdf)
[^2]: Estos y otros detalles proceden de la charla de Alexei Starovoitov en NetDev en 2015, [«BPF – máquina virtual en el núcleo (BPF – in-kernel virtual machine)»](https://netdevconf.info//0.1/docs/starovoitov-bpf_netdev01_2015feb13.pdf).
[^3]: [La documentación del núcleo](https://docs.kernel.org/trace/kprobes.html) describe en detalle cómo funcionan las kprobes.
[^4]: Este dato increíble procede de la charla de Daniel Borkmann en KubeCon 2020, [«eBPF y Kubernetes: pequeños ayudantes para escalar microservicios (eBPF and Kubernetes: Little Helper Minions for Scaling Microservices)»](https://www.youtube.com/watch?v=99jUcLt3rSk&t=655s).
[^5]: Para más detalles sobre el límite de instrucciones y el «límite de complejidad», consulta [https://oreil.ly/0iVer](https://oreil.ly/0iVer).
[^6]: Extraído de «¿Qué es eBPF? (What Is eBPF?)», de Liz Rice. Copyright © 2022 O'Reilly Media. Usado con permiso.
[^7]: [«El tamaño del código de Linux 5.12 ronda los 28,8 millones de líneas»](https://www.phoronix.com/news/Linux-5.12-rc1-Code-Size). Phoronix, marzo de 2021.
[^8]: Jiang Y, Adams B, German DM. 2013. [«¿Se aceptará mi parche? ¿Y cuánto tardará?»](https://dl.acm.org/doi/pdf/10.5555/2487085.2487111) (2013). Según este estudio, el 33 % de los parches son aceptados y la mayoría de los parches tarda entre tres y seis meses en aceptarse.
[^9]: Afortunadamente, los parches de seguridad para funcionalidades existentes se publican más rápidamente.
[^10]: Høiland-Jørgensen T, Brouer JD, Borkmann D et al. [«eXpress Data Path: procesamiento rápido y programable de paquetes en el núcleo del sistema operativo»](https://dl.acm.org/doi/10.1145/3281411.3281443). Actas de la 14.ª edición de la Conferencia Internacional sobre Experimentación y Tecnologías de Red (CoNEXT '18). Association for Computing Machinery; 2018: 54–66.
