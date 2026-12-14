# Prefacio

En la comunidad cloud native y en el ámbito tecnológico en general, eBPF se ha convertido en uno de los temas técnicos más candentes de los últimos años. En ámbitos como las redes, la seguridad y la observabilidad, una nueva generación de [herramientas y proyectos potentes](https://ebpf.io/applications) se está construyendo (y sigue apareciendo) sobre la plataforma eBPF. En comparación con antes, ofrecen un mejor rendimiento y una mayor precisión. Conferencias relacionadas con eBPF como la [cumbre de eBPF](https://ebpf.io/summit-2022) y el [día de eBPF cloud native](https://www.youtube.com/playlist?list=PLDg_GiBbAx-lZtLQtDaoj_eoMfmGzSmxo) atraen a miles de asistentes y espectadores y, en el momento de escribir estas líneas, la comunidad de [eBPF Slack](http://ebpf.io/slack) cuenta con más de 14 000 miembros.

¿Por qué se ha elegido eBPF como tecnología subyacente para numerosas herramientas de infraestructura? ¿Cómo logra las mejoras de rendimiento que promete? ¿Cómo funciona eBPF en ámbitos técnicos tan distintos como el trazado de rendimiento y el cifrado del tráfico de red?

Este libro pretende responder a estas preguntas haciendo que comprendas cómo funciona eBPF y ofreciendo una introducción a la escritura de código eBPF.

## ¿Para quién es este libro?

Este libro está dirigido a desarrolladores, administradores de sistemas, personal de operaciones y estudiantes interesados en eBPF que desean profundizar en cómo funciona. Proporciona la base para aquellos que quieren escribir sus propios programas eBPF. Dado que eBPF ofrece una plataforma excelente para la nueva generación de infraestructura y herramientas, es probable que los desarrolladores de eBPF tengan muy buenas oportunidades laborales en los próximos años.

Incluso si no tienes intención de escribir código eBPF tú mismo, este libro te seguirá siendo útil. Si trabajas en operaciones, seguridad o cualquier función relacionada con la infraestructura de software, es muy probable que ahora o en los próximos años entres en contacto con herramientas basadas en eBPF. Entender cómo funcionan estas herramientas por dentro te permitirá utilizarlas de forma más eficaz. Por ejemplo, si sabes cómo se desencadenan los eventos que ejecutan un programa eBPF, podrás entender mejor qué está midiendo exactamente una herramienta basada en eBPF cuando muestra métricas de rendimiento. Si eres desarrollador de aplicaciones, también es posible que entres en contacto con algunas herramientas basadas en eBPF: por ejemplo, cuando ajustes el rendimiento de tu aplicación, podrías usar una herramienta como [Parca](https://www.parca.dev/) para generar gráficos de llama que muestren qué funciones consumen más tiempo. Si estás evaluando herramientas de seguridad, este libro te ayudará a entender en qué consisten las ventajas de eBPF y cómo evitar usarlo de forma ingenua, reduciendo su eficacia frente a los ataques.

Aunque ahora mismo no uses herramientas eBPF, espero que este libro te ofrezca algunas ideas interesantes y te permita conocer ámbitos de Linux que quizá nunca habías tenido en cuenta. La mayoría de los desarrolladores da el núcleo por sentado, porque usa las cómodas abstracciones de alto nivel que ofrecen los lenguajes de programación, lo que les permite centrarse en el trabajo de desarrollo de aplicaciones, ¡que ya es bastante difícil! Usan herramientas como depuradores y analizadores de rendimiento para trabajar con eficacia. Entender cómo funcionan por dentro un depurador o una herramienta de rendimiento puede ser interesante, pero no es imprescindible. Sin embargo, para muchas personas, profundizar para saber más es interesante y enriquecedor[^1]. Del mismo modo, la mayoría de la gente usará herramientas eBPF sin preocuparse de cómo están construidas. Como dijo [Arthur C. Clarke](https://www.oxfordreference.com/display/10.1093/acref/9780191826719.001.0001/q-oro-ed4-00003041): «Cualquier tecnología lo bastante avanzada es indistinguible de la magia». Pero, a título personal, me gusta profundizar y descubrir qué hay detrás de la magia. Quizá tú seas como yo y sientas la necesidad de explorar la programación eBPF para comprender mejor el potencial de esta tecnología. Si es así, estoy seguro de que te gustará este libro.

## Contenido del libro

eBPF evoluciona a un ritmo bastante rápido, lo que hace que sea bastante difícil escribir un libro de referencia exhaustivo que no requiera actualizaciones frecuentes. Sin embargo, hay algunos principios fundamentales y conceptos básicos que difícilmente cambiarán de forma significativa, y son precisamente estos los que trata este libro.

El capítulo 1 sienta las bases del libro, presenta por qué eBPF es una tecnología tan potente y explica cómo ejecutar programas personalizados en el núcleo de un sistema operativo permite realizar numerosas funciones apasionantes.

En el capítulo 2, el contenido se vuelve más concreto y verás algunos ejemplos de «Hello World» que te presentarán los conceptos de programa eBPF y mapa (map).

En el capítulo 3 se profundiza en los programas eBPF y en cómo se ejecutan en el núcleo, mientras que el capítulo 4 explora la interfaz entre las aplicaciones del espacio de usuario y los programas eBPF.

En los últimos años, uno de los grandes retos de eBPF ha sido el problema de la compatibilidad entre versiones del núcleo. El capítulo 5 presenta el método «compilar una vez, ejecutar en todas partes» (compile once, run everywhere, CO-RE) para resolver este problema.

El proceso de verificación es quizá la característica más importante que distingue a eBPF de los módulos del núcleo. Te presentaré el verificador de eBPF en el capítulo 6.

En el capítulo 7 conocerás muchos tipos distintos de programas eBPF y sus puntos de adjunción (attachment points). Muchos de estos puntos de adjunción se encuentran en la pila de protocolos de red, y el capítulo 8 explorará con más detalle la aplicación de eBPF en funciones de red. El capítulo 9, por su parte, explora la aplicación de eBPF en la construcción de herramientas de seguridad.

Si quieres escribir aplicaciones del espacio de usuario que interactúen con programas eBPF, hay muchas bibliotecas y frameworks disponibles para ayudarte. El capítulo 10 ofrece un resumen de las opciones en diversos lenguajes de programación.

Por último, en el capítulo 11 echaré un vistazo a algunos posibles desarrollos futuros en el ámbito de eBPF.

## Conocimientos previos

Este libro presupone que estás familiarizado con los comandos básicos de la shell de Linux y con el concepto de usar un compilador para convertir código fuente en un programa ejecutable. El libro incluye algunos ejemplos sencillos de Makefile y presupone que tienes al menos un conocimiento básico de cómo make usa estos ficheros.

El libro contiene una gran cantidad de ejemplos de código en Python, C y Go. No necesitas dominar estos lenguajes en profundidad para aprovecharte de los ejemplos, pero si te gusta leer código, obtendrás más provecho de este libro. También presupongo que conoces el concepto de puntero, que sirve para identificar posiciones de memoria.

## Código de ejemplo y ejercicios

Este libro contiene una gran cantidad de ejemplos de código. Si quieres probar estos ejemplos tú mismo, puedes acceder a [https://github.com/lizrice/learning-ebpf](https://github.com/lizrice/learning-ebpf) para obtener el repositorio de GitHub asociado y las instrucciones para instalar y ejecutar el código.

También he incluido ejercicios al final de la mayoría de los capítulos para ayudarte a explorar la programación eBPF ampliando los ejemplos o escribiendo tus propios programas.

Como eBPF evoluciona constantemente, las características de las que dispones dependen de la versión del núcleo que ejecutes. Muchas limitaciones aplicables a versiones anteriores se han eliminado o relajado en versiones posteriores. El proyecto Iovisor ofrece un [útil resumen de cuándo se añadió cada característica BPF en las distintas versiones del núcleo](https://github.com/iovisor/bcc/blob/master/docs/kernel-versions.md); en este libro he intentado indicar la versión concreta en la que se añadió cada característica descrita. Estos ejemplos se probaron en un núcleo de la versión 5.15, pero en el momento de escribir estas líneas, algunas distribuciones populares de Linux aún no admiten una versión del núcleo tan reciente. Si lees este libro justo después de su publicación, es posible que descubras que algunas características no funcionan en el núcleo de Linux que usa tu entorno de producción.

## ¿eBPF solo es adecuado para Linux?

eBPF se desarrolló originalmente para Linux. En realidad, este enfoque podría aplicarse por completo a otros sistemas operativos: de hecho, Microsoft ya está desarrollando una [implementación de eBPF para la plataforma Windows](https://github.com/microsoft/ebpf-for-windows). Comento esto brevemente en el capítulo 11, pero el resto del libro se centrará en la implementación de Linux, y todos los ejemplos se basan en Linux.

## Convenciones utilizadas en este libro

En este libro se utilizan las siguientes convenciones tipográficas:

- *Cursiva*: se usa para indicar términos nuevos, URL, direcciones de correo electrónico, nombres de fichero y extensiones de fichero.

- `Fuente monoespaciada`: se usa para listados de programas y para referirse en un párrafo a elementos de un programa, como nombres de variable o de función, bases de datos, tipos de datos, variables de entorno, sentencias y palabras clave.

- **`Fuente monoespaciada en negrita`**: muestra comandos u otro texto que el usuario debe escribir literalmente.

- *`Fuente monoespaciada en cursiva`*: muestra valores que debe proporcionar el usuario o que están determinados por el contexto.

> [!TIP]
> Este elemento indica un consejo o una sugerencia.


> [!NOTE]
> Este elemento indica una nota general.


> [!WARNING]
> Este elemento indica una advertencia o precaución.

[^1]: En la conferencia dotGo de París en 2017, [di una charla sobre cómo funcionan los depuradores](https://www.youtube.com/watch?v=TBrv17QyUE0).
