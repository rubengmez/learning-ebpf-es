# Capítulo 11. La evolución futura de eBPF

¡eBPF aún no ha terminado! Como la mayoría del software, sigue en desarrollo en el núcleo de Linux, y además se sigue añadiendo al sistema operativo Windows. En este capítulo exploraremos las posibles direcciones futuras de esta tecnología.

Desde que BPF se introdujo en el núcleo de Linux, ha evolucionado hasta convertirse en un subsistema con su propia lista de correo y sus propios mantenedores. (Un homenaje a Alexei Starovoitov y Andrii Nakryiko, de Meta, y a Daniel Borkmann, de Isovalent, que mantienen el subárbol BPF en el núcleo de Linux). A medida que la popularidad de eBPF y el interés por él se han extendido más allá de la comunidad del núcleo de Linux, ha tenido sentido crear una institución neutral que coordine la colaboración entre todas las partes. Esa institución es la Fundación eBPF.

## La Fundación eBPF

La [Fundación eBPF](https://ebpf.io/foundation) fue fundada por Google, Isovalent, Meta (entonces llamada Facebook), Microsoft y Netflix en 2021, con el apoyo de la Linux Foundation. La fundación actúa como una institución neutral que puede poseer fondos y propiedad intelectual, para que las distintas empresas comerciales puedan colaborar entre sí.

Su objetivo no es cambiar la forma en que la comunidad del núcleo de Linux y los contribuyentes al subsistema BPF de Linux desarrollan la tecnología eBPF. Las actividades de la fundación están guiadas por el BPF Steering Committee (comité directivo de BPF), que está compuesto por completo por expertos técnicos que construyen la tecnología, incluidos los mantenedores de BPF del núcleo de Linux y representantes de otros proyectos centrales de eBPF.

La Fundación eBPF se centra en eBPF como plataforma tecnológica y en el desarrollo del ecosistema que apoya el desarrollo de eBPF. Los proyectos construidos sobre eBPF que buscan un organismo de gobernanza neutral pueden encontrar un hogar más adecuado en otras fundaciones. Por ejemplo, Cilium, Pixie y Falco forman parte de la Cloud Native Computing Foundation (CNCF), lo cual tiene sentido, ya que todos ellos están pensados para usarse en entornos cloud native.

Además de los mantenedores de Linux existentes, uno de los impulsores clave de esta colaboración es el interés de Microsoft en desarrollar eBPF en el sistema operativo Windows. Esto requiere definir un estándar de eBPF (Dave Thaler presentó el [estado actual del trabajo de estandarización](https://lpc.events/event/16/contributions/1355/attachments/973/2027/ebpf-standarization.pdf) en la Linux Plumbers Conference), para que un programa escrito para un sistema operativo pueda usarse en otro. Este trabajo se realiza bajo el patrocinio de la Fundación eBPF.

## eBPF con soporte para Windows

El trabajo de Microsoft en [eBPF con soporte para Windows](https://microsoft.github.io/ebpf-for-windows/) avanza sin contratiempos. Cuando escribí este artículo en los últimos meses de 2022, ya había una [demostración funcional](https://github.com/microsoft/ebpf-for-windows-demo) que mostraba el balanceo de carga de capa 4 de Cilium y el seguimiento de conexiones basado en eBPF ejecutándose en Windows.

Antes he mencionado que la programación eBPF es programación del núcleo y, a primera vista, un programa que se ejecuta en el núcleo de Linux y puede acceder a estructuras de datos del núcleo de Linux podría parecer poco intuitivo que también funcione en otro sistema operativo completamente distinto. Pero en la práctica, especialmente cuando se trata de programación de redes, hay muchos puntos en común entre todos los sistemas operativos. Tanto si un paquete de red se crea en una máquina Windows como en una Linux, su estructura es la misma, y las distintas capas de la pila de red deben procesarse de la misma manera.

También recordarás que un programa eBPF está formado por un conjunto de instrucciones de bytecode que procesa la máquina virtual (VM) del núcleo. ¡La máquina virtual también puede implementarse en Windows!

La figura 11-1 muestra una visión general de la arquitectura de eBPF con soporte para Windows, tomada del [repositorio de GitHub](https://github.com/microsoft/ebpf-for-windows) del proyecto. Como se puede ver en la figura, la versión de Windows de eBPF reutiliza algunos componentes de código abierto del ecosistema eBPF existente, como libbpf y el soporte de Clang para generar bytecode eBPF. El núcleo de Linux tiene licencia GPL, mientras que Windows es propietario, por lo que el proyecto de Windows no puede reutilizar ninguna parte de la implementación de Linux del verificador. (Hacerlo sería posible, pero exigiría que Microsoft publicara también el código fuente de Windows bajo la licencia GPL). En su lugar, utiliza el [verificador PREVAIL](https://vbpf.github.io/) y el [compilador JIT uBPF](https://github.com/iovisor/ubpf) (ambos con licencias permisivas, por lo que pueden ser usados por proyectos y organizaciones más amplios).

![](./figure-11-1.jpg)

Figura 11-1. Visión general de la arquitectura de eBPF para Windows, adaptada de [https://github.com/microsoft/ebpf-for-windows#architectural-overview](https://github.com/microsoft/ebpf-for-windows#architectural-overview)

Una diferencia interesante es que el código eBPF se verifica y se compila JIT en un entorno seguro de Windows en el espacio de usuario, en lugar de en el núcleo (el intérprete uBPF del núcleo en la figura 11-1 solo se usa en compilaciones de depuración, no en producción).

Esperar que cada programa eBPF escrito en Linux funcione en Windows no es realista. Pero esto no es muy distinto del reto de hacer que un programa eBPF funcione en distintas versiones del núcleo de Linux: incluso con soporte CO-RE, las estructuras de datos internas del núcleo pueden cambiar, y las estructuras de datos pueden añadirse o eliminarse entre versiones. El trabajo del programador eBPF consiste en gestionar estas posibilidades con elegancia.

Hablando de cambios en el núcleo de Linux, ¿qué cambios esperamos en eBPF en los próximos años?

## Evolución de eBPF en Linux

Desde la 3.15, las funcionalidades de eBPF han evolucionado casi al ritmo de cada versión del núcleo. Si quieres saber qué funcionalidades tiene cualquier versión concreta, el proyecto BCC ofrece una [lista útil](https://github.com/iovisor/bcc/blob/master/docs/kernel-versions.md). Por supuesto, también espero que en los próximos años se añadan más funcionalidades nuevas.

La mejor manera de predecir lo que va a ocurrir es escuchar las opiniones de quienes están investigando. Por ejemplo, en la Linux Plumbers Conference de 2022, el mantenedor de eBPF Alexei Starovoitov pronunció una charla en la que analizó cómo espera que evolucione el lenguaje C que usan los programas eBPF. (Alexei Starovoitov analiza en [este vídeo](https://www.youtube.com/watch?v=K08YCgALHDo) el recorrido de BPF desde un lenguaje C restringido hasta un lenguaje C ampliado y seguro). Hemos visto cómo eBPF ha pasado de admitir unos pocos miles de instrucciones a una complejidad casi ilimitada, y ha añadido soporte para bucles y un conjunto de funciones auxiliares de BPF en constante crecimiento. A medida que se añadan funcionalidades al C admitido y, con el soporte del verificador, el lenguaje C de eBPF podrá evolucionar hasta tener toda la flexibilidad del desarrollo de módulos del núcleo, pero con la seguridad y la carga dinámica de eBPF.

Algunas ideas más sobre nuevas características y funciones de eBPF que se están debatiendo y desarrollando incluyen:

- _Programas eBPF firmados_
  - La seguridad de la cadena de suministro de software ha sido un tema candente en los últimos años, y uno de sus elementos clave es poder verificar que el programa que pretendes ejecutar procede del origen esperado y no ha sido alterado. Una implementación habitual consiste en verificar la firma criptográfica que acompaña al programa. Podrías pensar que el núcleo puede hacer esto durante el paso de verificación del programa eBPF, pero lamentablemente ¡no es tan sencillo! Como has visto en este libro, el cargador del espacio de usuario ajusta dinámicamente el programa e incluye información sobre la ubicación de los mapas y la información relacionada con CO-RE, lo cual, desde el punto de vista de la firma, es difícil de distinguir de una modificación maliciosa. Este es un problema en el que la comunidad de eBPF está [trabajando activamente para encontrar una solución](https://lpc.events/event/16/contributions/1357/).
- _Punteros del núcleo de larga duración_
  - Los programas eBPF pueden usar funciones auxiliares o kfunc para obtener un puntero a un objeto del núcleo, pero el puntero solo es válido durante la ejecución del programa. Los punteros no se pueden almacenar en un mapa para recuperarlos después. La idea de dar [soporte para punteros tipados (typed pointer support)](https://lwn.net/Articles/900749/) hará esta área más flexible.
- _Asignación de memoria_
  - Para los programas eBPF, simplemente llamar a una función de asignación de memoria (como `kmalloc()`) no es seguro, pero hay [una propuesta](https://lwn.net/ml/bpf/20220623003230.37497-1-alexei.starovoitov@gmail.com/) que plantea una alternativa específica para eBPF.

¿Cuándo podrás aprovechar las nuevas funcionalidades de eBPF que vayan apareciendo? Como usuario final, las funcionalidades que puedas aprovechar dependen de la versión del núcleo que ejecutes en producción, tal como comenté en el capítulo 1, y la versión del núcleo puede tardar años en convertirse en una distribución estable de Linux. Como individuo, quizá elijas la versión más reciente del núcleo, pero la inmensa mayoría de las organizaciones que despliegan servidores usan versiones estables y con soporte. El programador eBPF debe tener en cuenta que, si su código aprovecha las funcionalidades más recientes añadidas al núcleo, es improbable que esas funcionalidades se usen en la mayoría de los entornos de producción en los próximos años. Algunas organizaciones pueden tener una necesidad lo bastante urgente como para que merezca la pena adoptar antes una nueva versión del núcleo, con el fin de adoptar cuanto antes las nuevas funcionalidades de eBPF.

Por ejemplo, en otra charla prospectiva sobre [construir la red del futuro](https://www.youtube.com/watch?v=Kvdh78TURck), Daniel Borkmann analizó una funcionalidad llamada _Big TCP_. Esta funcionalidad se añadió en la versión 5.19 de Linux y, mediante el procesamiento por lotes de paquetes de red en el núcleo, lleva la velocidad de red a 100 GBit/s (o incluso más). La mayoría de las distribuciones de Linux no admitirán una versión del núcleo tan nueva durante años, pero para las instituciones profesionales que procesan grandes volúmenes de tráfico de red, quizá merezca la pena actualizar cuanto antes. Añadir soporte para Big TCP hoy en eBPF y Cilium significa que los usuarios a gran escala pueden usarlo, aunque la mayoría de nosotros no podamos activarlo todavía.

Como eBPF permite ajustar dinámicamente el código del núcleo, tenemos motivos para esperar que se use para resolver problemas «en producción». En el capítulo 9 aprendiste cómo usar eBPF para reducir las vulnerabilidades del núcleo; además, se está trabajando en usar eBPF para ayudar a dar soporte a dispositivos de hardware como [dispositivos de interfaz humano-ordenador](https://lwn.net/Articles/909109/) (ratones, teclados y controladores de juego, entre otros). Este trabajo se está llevando a cabo sobre la base del soporte existente.

## eBPF es una plataforma, no una característica

Hace aproximadamente una década, la nueva tecnología más candente eran los contenedores, y parecía que todo el mundo hablaba de qué son los contenedores y qué ventajas aportan. Hoy, eBPF se encuentra en una fase similar, con una gran cantidad de charlas en conferencias y entradas de blog —he mencionado varias en este libro— que ensalzan las ventajas de eBPF. Hoy, los contenedores forman parte de la vida diaria de muchos desarrolladores, ya sea ejecutando código localmente con Docker u otro entorno de ejecución de contenedores, o desplegando código en un entorno Kubernetes. ¿Se convertirá eBPF también en una parte habitual del conjunto de herramientas de todo el mundo?

Creo que la respuesta es no, o al menos no directamente. La mayoría de los usuarios no escribirá directamente programas eBPF ni usará utilidades como `bpftool` para manipularlos manualmente. Pero interactuará periódicamente con herramientas construidas con eBPF, ya sea para medición del rendimiento, depuración, redes, seguridad, trazado o las numerosas demás funciones que aún no se han implementado con eBPF. Es posible que el usuario no sepa que está usando eBPF, igual que quizá no sepa que, cuando usa contenedores, está usando funcionalidades del núcleo como los espacios de nombres y cgroup.

Hoy en día, los proyectos y proveedores que conocen eBPF están destacando su uso de eBPF, porque eBPF es potente y tiene numerosas ventajas. A medida que los proyectos y productos basados en eBPF ganan cada vez más atención y cuota de mercado, eBPF se está convirtiendo en la plataforma tecnológica por defecto para las herramientas de infraestructura.

El conocimiento de programación eBPF es ahora, y seguirá siendo, una habilidad muy demandada pero relativamente escasa, igual que hoy desarrollar el núcleo es mucho menos común que desarrollar aplicaciones empresariales o juegos. Si te gusta profundizar en sistemas de más bajo nivel y quieres construir las herramientas de infraestructura necesarias, las habilidades en eBPF te serán de gran ayuda. ¡Espero que este libro te ayude en tu viaje por eBPF!

## Lecturas adicionales

En este libro he proporcionado referencias a artículos concretos y páginas de documentación. A continuación se enumeran algunos recursos adicionales, con la esperanza de que te ayuden en tu viaje por eBPF:

- Sitio web de la comunidad eBPF [ebpf.io](https://ebpf.io/)
- Referencias sobre BPF y XDP en la [documentación de Cilium](https://docs.cilium.io/en/stable/)
- [Documentación del núcleo de Linux sobre BPF](https://docs.kernel.org/bpf/index.html)
- Sitio web de [Brendan Gregg](https://www.brendangregg.com/) sobre el uso de eBPF para la evaluación del rendimiento y la observabilidad
- El [sitio web de Andrii Nakryiko](https://nakryiko.com/), especialmente para más información sobre CO-RE y libbpf
- [Lwn.net](https://lwn.net/), un excelente recurso sobre actualizaciones del núcleo de Linux, incluido el subsistema BPF
- [Elixir.bootlin.com](https://elixir.bootlin.com/linux/latest/source), donde puedes explorar el código fuente de Linux
- [eCHO](https://www.youtube.com/playlist?list=PLDg_GiBbAx-mY3VFLPbLHcxo6wUjejAOC), una retransmisión en directo semanal que trata diversos temas de las comunidades de eBPF y Cilium (la autora de este artículo es ponente habitual de esa retransmisión).

## Conclusión

¡Felicidades por haber terminado este libro!

Espero que, al leer el libro *Aprender eBPF*, hayas profundizado en el extraordinario poder de eBPF. Quizá te inspire a escribir tu propio código eBPF o a probar algunas de las herramientas de las que he hablado. Si ya has decidido hacer algún tipo de programación eBPF, espero que este libro te haya dado la confianza para saber cómo empezar. ¡Y si has completado los ejercicios mientras leías este libro, mejor todavía!

Si te interesa eBPF, hay muchas maneras de participar en la comunidad. El mejor punto de partida es el sitio web [ebpf.io](https://ebpf.io/). Te proporcionará las últimas noticias, proyectos, actividades y eventos, y también ofrece los canales de [eBPF Slack](http://ebpf.io/slack), donde puedes encontrar a personas con conocimientos especializados que responderán a cualquiera de tus preguntas.

Agradezco cualquier comentario, observación y sugerencia de modificación que quieras hacer sobre este artículo. Puedes enviar tus comentarios a través del repositorio de GitHub que acompaña a este libro: [github.com/lizrice/learning-ebpf](https://github.com/lizrice/learning-ebpf). También me encantaría conocer tu opinión directamente. Puedes encontrarme en muchos lugares de internet como @lizrice.
