import * as THREE from "three";
import { gsap } from "gsap";

type SceneStep = { id: string; actor: string; title: string; summary: string };

export class JourneyScene {
  private container: HTMLElement;
  private steps: SceneStep[];
  private renderer: THREE.WebGLRenderer | null = null;
  private scene = new THREE.Scene();
  private camera = new THREE.PerspectiveCamera(46, 1, 0.1, 100);
  private nodes: THREE.Mesh[] = [];
  private rings: THREE.Mesh[] = [];
  private packet: THREE.Mesh | null = null;
  private frame = 0;
  private look = { x: 0, y: 0, z: 0 };
  private resizeObserver: ResizeObserver | null = null;
  private current = 0;
  private reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  constructor(container: HTMLElement, steps: SceneStep[]) {
    this.container = container;
    this.steps = steps;
  }

  init(): void {
    const width = this.container.clientWidth || 800;
    const height = this.container.clientHeight || 520;
    this.renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    this.renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    this.renderer.setSize(width, height);
    this.renderer.domElement.style.width = "100%";
    this.renderer.domElement.style.height = "100%";
    this.renderer.domElement.style.display = "block";
    this.container.appendChild(this.renderer.domElement);

    this.scene.background = null;
    this.scene.fog = new THREE.FogExp2(0x0a0e14, 0.025);
    this.camera.position.set(0, 2.6, 11);
    this.camera.lookAt(0, 0, 0);

    this.scene.add(new THREE.AmbientLight(0x8ea6c4, 1.3));
    const key = new THREE.PointLight(0x2dd4bf, 55, 30);
    key.position.set(2, 6, 7);
    this.scene.add(key);
    const fill = new THREE.PointLight(0x60a5fa, 30, 30);
    fill.position.set(-6, 2, 5);
    this.scene.add(fill);

    const positions = this.steps.map((_, i) => {
      const t = i / Math.max(1, this.steps.length - 1);
      return new THREE.Vector3(-8 + t * 16, Math.sin(t * Math.PI * 3) * 0.9, -Math.sin(t * Math.PI) * 2.2);
    });

    positions.forEach((pos, i) => {
      const geometry = new THREE.IcosahedronGeometry(0.42, 2);
      const material = new THREE.MeshStandardMaterial({
        color: 0x12202c, emissive: 0x2dd4bf, emissiveIntensity: 0.12,
        metalness: 0.65, roughness: 0.3,
      });
      const node = new THREE.Mesh(geometry, material);
      node.position.copy(pos);
      node.userData.index = i;
      this.nodes.push(node);
      this.scene.add(node);

      const ring = new THREE.Mesh(
        new THREE.RingGeometry(0.62, 0.68, 48),
        new THREE.MeshBasicMaterial({ color: 0x2dd4bf, transparent: true, opacity: 0.25, side: THREE.DoubleSide }),
      );
      ring.position.copy(pos);
      ring.lookAt(this.camera.position);
      this.rings.push(ring);
      this.scene.add(ring);

      if (i > 0) {
        const from = positions[i - 1];
        if (from) {
          const line = new THREE.Line(
            new THREE.BufferGeometry().setFromPoints([from, pos]),
            new THREE.LineBasicMaterial({ color: 0x30435c, transparent: true, opacity: 0.7 }),
          );
          this.scene.add(line);
        }
      }
    });

    this.packet = new THREE.Mesh(
      new THREE.SphereGeometry(0.13, 16, 16),
      new THREE.MeshBasicMaterial({ color: 0x2dd4bf }),
    );
    const origin = positions[0];
    if (origin) this.packet.position.copy(origin);
    this.scene.add(this.packet);

    this.resizeObserver = new ResizeObserver(() => this.resize());
    this.resizeObserver.observe(this.container);
    this.setStep(0, true);
    this.animate();
  }

  private resize(): void {
    if (!this.renderer) return;
    const width = this.container.clientWidth || 800;
    const height = this.container.clientHeight || 520;
    this.renderer.setSize(width, height, false);
    this.camera.aspect = width / height;
    this.camera.updateProjectionMatrix();
  }

  setStep(index: number, immediate = false): void {
    const node = this.nodes[index];
    if (!node) return;
    const previous = this.current;
    this.current = index;
    const instant = this.reduced || immediate;
    this.nodes.forEach((n, i) => {
      const material = n.material as THREE.MeshStandardMaterial;
      gsap.to(material, { emissiveIntensity: i === index ? 0.85 : 0.12, duration: instant ? 0 : 0.4 });
    });
    this.rings.forEach((ring, i) => {
      const material = ring.material as THREE.MeshBasicMaterial;
      gsap.to(material, { opacity: i === index ? 0.9 : 0.2, duration: instant ? 0 : 0.4 });
    });
    gsap.to(this.look, {
      x: node.position.x, y: node.position.y, z: node.position.z,
      duration: instant ? 0 : 1.15, ease: "power2.inOut",
    });
    gsap.to(this.camera.position, {
      x: node.position.x + 1.1, y: node.position.y + 1.7, z: node.position.z + 6.2,
      duration: instant ? 0 : 1.15, ease: "power2.inOut",
    });
    if (this.packet && previous !== index && this.nodes[previous]) {
      this.packet.position.copy(this.nodes[previous].position);
      gsap.to(this.packet.position, {
        x: node.position.x, y: node.position.y, z: node.position.z,
        duration: instant ? 0 : 0.9, ease: "power2.inOut",
      });
    }
    if (instant) this.renderFrame();
  }

  private renderFrame(): void {
    if (!this.renderer) return;
    this.camera.lookAt(this.look.x, this.look.y, this.look.z);
    this.renderer.render(this.scene, this.camera);
  }

  private animate = (): void => {
    if (!this.renderer) return;
    // Reduced motion: draw one static frame and never start the rAF loop.
    if (!this.reduced) this.frame = requestAnimationFrame(this.animate);
    if (!this.reduced) {
      this.nodes.forEach((node, i) => {
        node.rotation.y += i === this.current ? 0.012 : 0.003;
      });
      this.rings.forEach((ring) => ring.lookAt(this.camera.position));
    }
    this.renderFrame();
  };

  dispose(): void {
    cancelAnimationFrame(this.frame);
    this.resizeObserver?.disconnect();
    this.renderer?.dispose();
    this.renderer?.domElement.remove();
  }
}
