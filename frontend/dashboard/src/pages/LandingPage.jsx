import React, { useRef, useEffect, useState, Suspense, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { Canvas, useFrame } from '@react-three/fiber';
import { useGLTF, Float, Environment, ContactShadows } from '@react-three/drei';
import { gsap } from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';

// Register GSAP ScrollTrigger
gsap.registerPlugin(ScrollTrigger);

// ElectricBorder Component - Ultra Smooth
const ElectricBorder = ({ children, isActive = false }) => {
  const borderRef = useRef();
  
  useEffect(() => {
    if (!isActive || !borderRef.current) return;
    
    let animationId;
    
    const animate = () => {
      const time = Date.now() * 0.002;
      const element = borderRef.current;
      
      if (element) {
        const intensity1 = 0.5 + Math.sin(time * 1.1) * 0.25;
        const intensity2 = 0.4 + Math.cos(time * 0.7) * 0.35;
        const intensity3 = 0.6 + Math.sin(time * 1.3) * 0.2;
        
        element.style.boxShadow = `
          0 0 ${8 + intensity1 * 12}px rgba(139, 92, 246, ${0.6 + intensity1 * 0.3}),
          0 0 ${15 + intensity2 * 20}px rgba(125, 249, 255, ${0.4 + intensity2 * 0.25}),
          0 0 ${25 + intensity3 * 30}px rgba(255, 255, 255, ${0.2 + intensity3 * 0.15}),
          inset 0 0 ${5 + intensity1 * 6}px rgba(139, 92, 246, ${0.3 + intensity1 * 0.15})
        `;
        
        element.style.border = `2px solid rgba(${139 + intensity2 * 40}, ${92 + intensity1 * 80}, 246, ${0.8 + intensity3 * 0.15})`;
      }
      
      animationId = requestAnimationFrame(animate);
    };
    
    animate();
    
    return () => {
      if (animationId) cancelAnimationFrame(animationId);
    };
  }, [isActive]);
  
  return (
    <div 
      ref={borderRef}
      className="relative overflow-hidden rounded-3xl"
      style={{ 
        transition: 'all 0.8s cubic-bezier(0.25, 0.46, 0.45, 0.94)',
        border: isActive ? '2px solid rgba(139, 92, 246, 0.8)' : '2px solid rgba(139, 92, 246, 0.3)'
      }}
    >
      {children}
    </div>
  );
};

// 3D Shield Model Component - Simplified
const Shield3DModel = () => {
  const meshRef = useRef();
  const { scene } = useGLTF('/models/scene.glb');
  
  useFrame((state) => {
    if (meshRef.current) {
      meshRef.current.rotation.y += 0.004;
      meshRef.current.position.y = Math.sin(state.clock.elapsedTime * 0.6) * 0.12;
    }
  });

  return (
    <Float speed={1.2} rotationIntensity={0.15} floatIntensity={0.25}>
      <primitive 
        ref={meshRef} 
        object={scene} 
        scale={[0.3, 0.3, 0.3]}
        position={[0, -0.3, 0]}
      />
    </Float>
  );
};

// Simplified Fallback Shield - No complex THREE.js operations
const FallbackShield = ({ isCenter = false }) => {
  const meshRef = useRef();
  const scale = isCenter ? [0.08, 0.08, 0.08] : [0.3, 0.3, 0.3];
  
  useFrame((state) => {
    if (meshRef.current) {
      if (isCenter) {
        meshRef.current.rotation.y += 0.006;
        meshRef.current.rotation.z = Math.sin(state.clock.elapsedTime * 0.3) * 0.06;
        meshRef.current.position.y = Math.sin(state.clock.elapsedTime * 0.5) * 0.03;
      } else {
        meshRef.current.rotation.y += 0.008;
        meshRef.current.position.y = Math.sin(state.clock.elapsedTime * 0.8) * 0.1;
      }
    }
  });

  return (
    <Float speed={1.5} rotationIntensity={0.12} floatIntensity={0.2}>
      <mesh ref={meshRef} position={[0, 0, 0]} scale={scale}>
        <cylinderGeometry args={[1, 0.6, 0.3, 8]} />
        <meshStandardMaterial 
          color="#8B5CF6" 
          metalness={0.9}
          roughness={0.1}
          emissive="#4C1D95"
          emissiveIntensity={0.3}
        />
      </mesh>
    </Float>
  );
};

// 3D Model with Error Boundary
const Shield3D = ({ isCenter = false }) => {
  const [modelError, setModelError] = useState(false);

  return (
    <Suspense fallback={<FallbackShield isCenter={isCenter} />}>
      {!modelError ? (
        <Shield3DModel onError={() => setModelError(true)} />
      ) : (
        <FallbackShield isCenter={isCenter} />
      )}
    </Suspense>
  );
};

// Enhanced Background Particles
const BackgroundParticles = () => {
  const particlesRef = useRef();
  
  useFrame((state) => {
    if (particlesRef.current) {
      particlesRef.current.rotation.y += 0.0008;
      particlesRef.current.rotation.x += 0.0004;
    }
  });

  return (
    <group ref={particlesRef}>
      {Array.from({ length: 60 }).map((_, i) => (
        <mesh
          key={i}
          position={[
            (Math.random() - 0.5) * 45,
            (Math.random() - 0.5) * 45,
            (Math.random() - 0.5) * 45
          ]}
        >
          <sphereGeometry args={[0.012, 6, 6]} />
          <meshBasicMaterial 
            color={i % 3 === 0 ? "#8B5CF6" : i % 3 === 1 ? "#6366F1" : "#3B82F6"} 
            opacity={Math.random() * 0.5 + 0.4} 
            transparent 
          />
        </mesh>
      ))}
    </group>
  );
};

// Enhanced Swiper-style Cards
const SwiperStyleCards = () => {
  const [currentCard, setCurrentCard] = useState(0);
  const [isDragging, setIsDragging] = useState(false);
  const [startX, setStartX] = useState(0);
  const [dragOffset, setDragOffset] = useState(0);

  const features = [
    {
      icon: "🎣",
      title: "Phishing Detector",
      description: "Advanced AI-powered phishing detection with real-time threat intelligence and machine learning pattern recognition for comprehensive email security",
      gradient: "from-purple-600 to-purple-800"
    },
    {
      icon: "🛡️",
      title: "Threat Detection", 
      description: "Real-time behavioral threat monitoring with advanced malware detection, comprehensive logging systems, and automated response protocols",
      gradient: "from-purple-700 to-purple-900"
    },
    {
      icon: "🔍",
      title: "Vulnerability Scanner",
      description: "Comprehensive vulnerability assessment with automated penetration testing, detailed security reporting, and continuous monitoring",
      gradient: "from-purple-800 to-black"
    }
  ];

  const nextCard = useCallback(() => {
    setCurrentCard((prev) => (prev + 1) % features.length);
  }, [features.length]);

  const prevCard = useCallback(() => {
    setCurrentCard((prev) => (prev - 1 + features.length) % features.length);
  }, [features.length]);

  const handleMouseMove = useCallback((e) => {
    if (!isDragging) return;
    const currentX = e.clientX;
    const offset = currentX - startX;
    setDragOffset(offset);
  }, [isDragging, startX]);

  const handleMouseUp = useCallback(() => {
    if (!isDragging) return;
    setIsDragging(false);
    
    if (dragOffset > 60) {
      prevCard();
    } else if (dragOffset < -60) {
      nextCard();
    }
    setDragOffset(0);
  }, [isDragging, dragOffset, nextCard, prevCard]);

  const handleMouseDown = (e) => {
    setIsDragging(true);
    setStartX(e.clientX);
    setDragOffset(0);
  };

  const handleTouchStart = (e) => {
    setIsDragging(true);
    setStartX(e.touches[0].clientX);
    setDragOffset(0);
  };

  const handleTouchMove = (e) => {
    if (!isDragging) return;
    const currentX = e.touches[0].clientX;
    const offset = currentX - startX;
    setDragOffset(offset);
  };

  const handleTouchEnd = () => {
    handleMouseUp();
  };

  useEffect(() => {
    const interval = setInterval(nextCard, 7000);
    return () => clearInterval(interval);
  }, [nextCard]);

  useEffect(() => {
    if (isDragging) {
      document.addEventListener('mousemove', handleMouseMove);
      document.addEventListener('mouseup', handleMouseUp);
    }

    return () => {
      document.removeEventListener('mousemove', handleMouseMove);
      document.removeEventListener('mouseup', handleMouseUp);
    };
  }, [isDragging, handleMouseMove, handleMouseUp]);

  return (
    <div className="relative w-full max-w-4xl mx-auto">
      <div 
        className="relative h-96 w-80 mx-auto cursor-grab active:cursor-grabbing select-none"
        onMouseDown={handleMouseDown}
        onTouchStart={handleTouchStart}
        onTouchMove={handleTouchMove}
        onTouchEnd={handleTouchEnd}
        style={{ 
          transform: isDragging ? `translateX(${dragOffset * 0.3}px)` : 'translateX(0px)',
          transition: isDragging ? 'none' : 'transform 1s cubic-bezier(0.25, 0.46, 0.45, 0.94)'
        }}
      >
        {features.map((feature, index) => {
          const offset = index - currentCard;
          const isActive = index === currentCard;
          const isPrev = offset === -1 || (currentCard === 0 && index === features.length - 1);
          const isNext = offset === 1 || (currentCard === features.length - 1 && index === 0);

          return (
            <div
              key={index}
              className={`absolute inset-0 transition-all duration-[1200ms] ease-out cursor-pointer ${
                isActive
                  ? 'z-30 scale-100 rotate-0 translate-x-0'
                  : isPrev
                  ? 'z-20 scale-95 -rotate-2 -translate-x-4 opacity-80'
                  : isNext
                  ? 'z-20 scale-95 rotate-2 translate-x-4 opacity-80'
                  : 'z-10 scale-90 opacity-20'
              }`}
              style={{
                transitionTimingFunction: 'cubic-bezier(0.25, 0.46, 0.45, 0.94)'
              }}
              onClick={() => setCurrentCard(index)}
            >
              <ElectricBorder isActive={isActive}>
                <div className={`h-full w-full bg-gradient-to-br ${feature.gradient} rounded-3xl backdrop-blur-xl p-8 shadow-2xl relative overflow-hidden`}>
                  {isActive && (
                    <>
                      <div className="absolute inset-2 border border-white/20 rounded-3xl" style={{
                        animation: 'pulse 3s cubic-bezier(0.25, 0.46, 0.45, 0.94) infinite'
                      }}></div>
                      <div className="absolute inset-0 bg-gradient-to-r from-white/10 via-purple-500/20 to-white/10 rounded-3xl" style={{
                        animation: 'pulse 3s cubic-bezier(0.25, 0.46, 0.45, 0.94) infinite'
                      }}></div>
                    </>
                  )}

                  <div className="text-center h-full flex flex-col justify-center relative z-10">
                    <div className={`text-6xl mb-6 transform transition-all duration-1000 ${
                      isActive ? 'scale-110 drop-shadow-[0_0_20px_rgba(255,255,255,0.9)]' : ''
                    }`} style={{
                      transitionTimingFunction: 'cubic-bezier(0.25, 0.46, 0.45, 0.94)'
                    }}>
                      {feature.icon}
                    </div>
                    <h3 className={`text-2xl font-bold mb-4 transition-all duration-800 ${
                      isActive ? 'text-white drop-shadow-[0_0_15px_rgba(255,255,255,0.7)]' : 'text-white'
                    }`} style={{
                      transitionTimingFunction: 'cubic-bezier(0.25, 0.46, 0.45, 0.94)'
                    }}>
                      {feature.title}
                    </h3>
                    <p className={`text-sm leading-relaxed transition-all duration-800 ${
                      isActive ? 'text-white/90' : 'text-gray-300'
                    }`} style={{
                      transitionTimingFunction: 'cubic-bezier(0.25, 0.46, 0.45, 0.94)'
                    }}>
                      {feature.description}
                    </p>
                  </div>
                </div>
              </ElectricBorder>
            </div>
          );
        })}
      </div>

      <div className="text-center mt-6 text-gray-400 text-sm">
        Drag to swipe or click any card to select
      </div>
    </div>
  );
};

// Completely Error-Free Center Shield Icon Component
const CenterShieldIcon = () => {
  return (
    <div className="center-security-icon absolute top-1/2 left-1/2 transform -translate-x-1/2 -translate-y-1/2 w-36 h-36 rounded-full bg-gradient-to-br from-purple-600 via-purple-700 to-black flex items-center justify-center shadow-2xl shadow-purple-500/50 border-4 border-purple-400/40 backdrop-blur-xl overflow-hidden z-10">
      {/* Animated background rings */}
      <div className="absolute inset-0 rounded-full border-2 border-purple-300/30 animate-ping"></div>
      <div className="absolute inset-2 rounded-full border border-purple-400/20" style={{
        animation: 'pulse 4s cubic-bezier(0.25, 0.46, 0.45, 0.94) infinite'
      }}></div>
      
      {/* SVG Shield Icon - No THREE.js dependencies */}
      <div className="relative z-10 flex items-center justify-center">
        <svg 
          className="w-16 h-16 text-white animate-security-pulse drop-shadow-lg" 
          fill="currentColor" 
          viewBox="0 0 24 24"
          xmlns="http://www.w3.org/2000/svg"
        >
          <path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4z"/>
          <path d="M10 17l-4-4 1.41-1.41L10 14.17l6.59-6.59L18 9l-8 8z" fill="rgba(125, 249, 255, 0.8)"/>
        </svg>
      </div>
      
      {/* Enhanced glow effects */}
      <div className="absolute inset-0 rounded-full bg-gradient-to-r from-purple-500/20 to-cyan-500/20 blur-sm"></div>
      <div className="absolute inset-4 rounded-full bg-gradient-to-r from-purple-400/10 to-cyan-400/10 blur-lg"></div>
    </div>
  );
};

const LandingPage = () => {
  const navigate = useNavigate();
  const heroRef = useRef();
  const buttonsRef = useRef();
  const cardsRef = useRef();
  const toolsCircleRef = useRef();
  const toolsRef = useRef();
  const circleContainerRef = useRef();
  const [mousePosition, setMousePosition] = useState({ x: 0, y: 0 });

  // Major tools for enhanced circle animation
  const majorTools = [
    { name: "Phishing Service", icon: "🎣", color: "text-purple-400" },
    { name: "Threat Detector", icon: "🛡️", color: "text-purple-300" },
    { name: "Custom Scanner", icon: "🔍", color: "text-purple-500" },
    { name: "CSRF Detector", icon: "🔒", color: "text-purple-600" },
    { name: "XSS Detector", icon: "⚡", color: "text-purple-400" },
    { name: "SQL Injection Scanner", icon: "💉", color: "text-purple-300" },
    { name: "Nikto Scanner", icon: "🌐", color: "text-purple-500" },
    { name: "OWASP ZAP Scanner", icon: "🔥", color: "text-purple-600" }
  ];

  // Updated Backend Tools Arsenal
  const backendTools = [
    { name: "Phishing Service", description: "Real-time phishing URL detection engine", category: "Detection", icon: "🎣", color: "text-purple-400" },
    { name: "Feature Extractor", description: "ML feature extraction for threat patterns", category: "Analysis", icon: "🔬", color: "text-purple-300" },
    { name: "Threat Detector", description: "Real-time behavioral threat monitoring", category: "Detection", icon: "🛡️", color: "text-purple-500" },
    { name: "CSRF Detector", description: "Cross-Site Request Forgery prevention", category: "Security", icon: "🔒", color: "text-purple-600" },
    { name: "Security Headers", description: "HTTP security headers validation", category: "Security", icon: "🛡️", color: "text-purple-400" },
    { name: "SQL Injection Scanner", description: "Database injection vulnerability testing", category: "Scanner", icon: "💉", color: "text-purple-300" },
    { name: "SSRF Detector", description: "Server-Side Request Forgery detection", category: "Security", icon: "🌐", color: "text-purple-500" },
    { name: "XSS Detector", description: "Cross-Site Scripting vulnerability scanner", category: "Scanner", icon: "⚡", color: "text-purple-600" },
    { name: "XXE Detector", description: "XML External Entity vulnerability analysis", category: "Security", icon: "📄", color: "text-purple-400" },
    { name: "Auth Routes", description: "Secure authentication routing system", category: "Authentication", icon: "🔑", color: "text-purple-300" },
    { name: "Auth Models", description: "User authentication and session management", category: "Authentication", icon: "👤", color: "text-purple-500" },
    { name: "Custom Scanner", description: "Proprietary vulnerability scanning engine", category: "Scanner", icon: "🔍", color: "text-purple-600" },
    { name: "Nikto Scanner", description: "Web server security vulnerability scanner", category: "Scanner", icon: "🌐", color: "text-purple-400" },
    { name: "OWASP ZAP Scanner", description: "Automated web application security testing", category: "Scanner", icon: "⚡", color: "text-purple-300" },
    { name: "Wapiti Scanner", description: "Web application vulnerability auditor", category: "Scanner", icon: "🕷️", color: "text-purple-500" }
  ];

  // Ultra Smooth mouse tracking
  useEffect(() => {
    let animationFrame;
    
    const handleMouseMove = (e) => {
      if (animationFrame) cancelAnimationFrame(animationFrame);
      
      animationFrame = requestAnimationFrame(() => {
        setMousePosition({
          x: (e.clientX / window.innerWidth) * 2 - 1,
          y: -(e.clientY / window.innerHeight) * 2 + 1
        });
      });
    };

    window.addEventListener('mousemove', handleMouseMove);
    return () => {
      window.removeEventListener('mousemove', handleMouseMove);
      if (animationFrame) cancelAnimationFrame(animationFrame);
    };
  }, []);

  useEffect(() => {
    // Ultra Smooth GSAP Animations
    const tl = gsap.timeline();

    // Hero section entrance
    tl.fromTo(heroRef.current, 
      { opacity: 0, y: 50, scale: 0.98 },
      { opacity: 1, y: 0, scale: 1, duration: 2.5, ease: "power2.out" }
    );

    // Buttons entrance
    tl.fromTo(buttonsRef.current?.children || [],
      { opacity: 0, y: 30, scale: 0.95 },
      { opacity: 1, y: 0, scale: 1, duration: 1.5, stagger: 0.12, ease: "back.out(1.2)" },
      "-=1"
    );

    // Cards animation
    ScrollTrigger.create({
      trigger: cardsRef.current,
      start: "top 85%",
      onEnter: () => {
        gsap.fromTo(".swiper-cards",
          { opacity: 0, y: 60, rotationX: 25 },
          { opacity: 1, y: 0, rotationX: 0, duration: 2, ease: "power2.out" }
        );
      }
    });

    // Circle animation
    ScrollTrigger.create({
      trigger: toolsCircleRef.current,
      start: "top 90%",
      onEnter: () => {
        // Center circle first
        gsap.fromTo(".center-security-icon",
          { scale: 0, rotation: 120, opacity: 0 },
          { scale: 1, rotation: 0, opacity: 1, duration: 2, ease: "back.out(1.3)" }
        );
        
        // Then tools
        gsap.fromTo(".circle-tool",
          { 
            scale: 0, 
            rotation: 120, 
            opacity: 0,
            y: 40
          },
          { 
            scale: 1, 
            rotation: 0, 
            opacity: 1,
            y: 0,
            duration: 2.5, 
            stagger: {
              amount: 2,
              from: "center"
            },
            ease: "elastic.out(1, 0.4)"
          }
        );

        // Start continuous rotation
        setTimeout(() => {
          gsap.to(circleContainerRef.current, {
            rotation: 360,
            duration: 80,
            ease: "none",
            repeat: -1
          });
        }, 2500);
      }
    });

    // Tools grid animation
    ScrollTrigger.create({
      trigger: toolsRef.current,
      start: "top 95%",
      onEnter: () => {
        gsap.fromTo(".tool-item",
          { 
            scale: 0, 
            opacity: 0,
            rotationZ: 15,
            y: 25
          },
          { 
            scale: 1, 
            opacity: 1,
            rotationZ: 0,
            y: 0,
            duration: 2, 
            stagger: {
              amount: 1.5,
              grid: "auto",
              from: "center"
            },
            ease: "back.out(1.1)"
          }
        );
      }
    });

    return () => {
      ScrollTrigger.getAll().forEach(trigger => trigger.kill());
    };
  }, []);

  return (
    <div className="min-h-screen bg-black text-white overflow-x-hidden relative">
      {/* Enhanced Custom CSS */}
      <style jsx>{`
        .swiper-cards {
          perspective: 1500px;
        }
        
        .center-security-icon {
          transform-style: preserve-3d;
        }
        
        .circle-tool {
          transform-style: preserve-3d;
          transition: all 0.6s cubic-bezier(0.25, 0.46, 0.45, 0.94);
        }
        
        .circle-tool:hover {
          transform: scale(1.12) translateZ(15px);
        }
        
        .tool-item {
          transform-style: preserve-3d;
          transition: all 0.6s cubic-bezier(0.25, 0.46, 0.45, 0.94);
        }
        
        .tool-item:hover {
          transform: scale(1.08) translateZ(8px);
        }
        
        @keyframes electricPulse {
          0%, 100% {
            box-shadow: 0 0 8px rgba(139, 92, 246, 0.6), 0 0 15px rgba(125, 249, 255, 0.4);
          }
          50% {
            box-shadow: 0 0 18px rgba(139, 92, 246, 0.9), 0 0 32px rgba(125, 249, 255, 0.7);
          }
        }

        @keyframes securityPulse {
          0%, 100% {
            transform: scale(1);
            filter: drop-shadow(0 0 12px rgba(139, 92, 246, 0.9)) drop-shadow(0 0 20px rgba(125, 249, 255, 0.4));
          }
          50% {
            transform: scale(1.05);
            filter: drop-shadow(0 0 20px rgba(139, 92, 246, 1)) drop-shadow(0 0 30px rgba(125, 249, 255, 0.7));
          }
        }
        
        .animate-security-pulse {
          animation: securityPulse 4s ease-in-out infinite;
        }

        /* Ultra Smooth scrolling */
        html {
          scroll-behavior: smooth;
        }

        /* Ultra Smooth transitions with hardware acceleration */
        * {
          transition-timing-function: cubic-bezier(0.25, 0.46, 0.45, 0.94);
          backface-visibility: hidden;
          -webkit-backface-visibility: hidden;
          transform-style: preserve-3d;
        }

        /* Enhanced button transitions with better performance */
        .btn-smooth {
          transition: all 0.8s cubic-bezier(0.25, 0.46, 0.45, 0.94);
          will-change: transform, box-shadow;
        }

        .btn-smooth:hover {
          transform: scale(1.05) translateY(-3px);
          box-shadow: 0 20px 40px rgba(139, 92, 246, 0.4);
        }

        /* Enhanced card animations */
        .card-smooth {
          transition: all 0.7s cubic-bezier(0.25, 0.46, 0.45, 0.94);
          will-change: transform;
        }

        .card-smooth:hover {
          transform: translateY(-8px) scale(1.02);
        }

        /* Smooth background blur transitions */
        .bg-smooth-blur {
          transition: backdrop-filter 0.5s ease-out, background-color 0.5s ease-out;
        }

        /* Fix for gradient text clipping */
        .bg-clip-text {
          -webkit-background-clip: text;
          background-clip: text;
          padding-bottom: 0.125rem;
          line-height: 1.4;
        }

        /* Ensure proper text rendering */
        h1, h2, h3 {
          text-rendering: optimizeLegibility;
          -webkit-font-smoothing: antialiased;
          -moz-osx-font-smoothing: grayscale;
        }
      `}</style>

      {/* Background */}
      <div className="fixed inset-0 bg-black">
        <div 
          className="absolute top-1/4 left-1/4 w-96 h-96 bg-gradient-to-r from-purple-900/30 to-purple-700/20 rounded-full blur-3xl transition-transform duration-[1500ms] ease-out"
          style={{
            transform: `translate(${mousePosition.x * 12}px, ${mousePosition.y * 12}px)`
          }}
        ></div>
        <div 
          className="absolute bottom-1/4 right-1/4 w-80 h-80 bg-gradient-to-r from-purple-800/20 to-purple-600/15 rounded-full blur-3xl transition-transform duration-[1500ms] ease-out"
          style={{
            transform: `translate(${mousePosition.x * -8}px, ${mousePosition.y * -8}px)`
          }}
        ></div>
        <div 
          className="absolute top-1/2 left-1/2 w-64 h-64 bg-gradient-to-r from-purple-700/15 to-purple-900/10 rounded-full blur-3xl transition-transform duration-[1500ms] ease-out"
          style={{
            transform: `translate(-50%, -50%) translate(${mousePosition.x * 6}px, ${mousePosition.y * 6}px)`
          }}
        ></div>
      </div>

      {/* Hero Section */}
      <section ref={heroRef} className="relative min-h-screen flex flex-col items-center justify-center px-4 z-10">
        <div className="absolute inset-0 z-0">
          <Canvas 
            camera={{ position: [0, 1, 6], fov: 45 }}
            gl={{ antialias: true, alpha: true }}
          >
            <ambientLight intensity={0.35} />
            <directionalLight position={[10, 10, 10]} intensity={0.9} color="#ffffff" />
            <pointLight position={[-10, -10, -10]} intensity={0.7} color="#8B5CF6" />
            <spotLight position={[0, 15, 0]} intensity={0.7} color="#6366F1" angle={0.3} />
            
            <Shield3D />
            <BackgroundParticles />
            
            <Environment preset="night" />
            <ContactShadows position={[0, -1.5, 0]} opacity={0.12} scale={10} blur={2.5} far={1.5} />
          </Canvas>
        </div>

        <div className="relative z-10 text-center max-w-5xl mx-auto">
          <h1 className="text-5xl md:text-7xl lg:text-8xl font-bold mb-8 bg-gradient-to-r from-white via-purple-300 to-purple-500 bg-clip-text text-transparent leading-relaxed pb-3">
            CYBERGUARDIAN
          </h1>
          
          <p className="text-lg md:text-xl lg:text-2xl text-gray-300 max-w-4xl mx-auto leading-relaxed mb-6">
            Advanced cybersecurity platform with real-time threat detection and comprehensive vulnerability assessment
          </p>
          
          <div className="mb-12 text-purple-400 font-medium">
            Powered by {backendTools.length}+ Professional Security Tools
          </div>
        </div>

        <div ref={buttonsRef} className="relative z-10 flex flex-col sm:flex-row gap-6 justify-center items-center">
          <button
            className="btn-smooth group bg-gradient-to-r from-purple-600/90 to-purple-800/90 hover:from-purple-700 hover:to-purple-900 text-white px-8 py-4 rounded-2xl font-semibold shadow-2xl hover:shadow-purple-500/40 backdrop-blur-xl border border-purple-400/30"
            onClick={() => navigate('/dashboard')}
          >
            <span className="flex items-center gap-2">
              <span>Take a Tour</span>
              <span className="group-hover:translate-x-1 transition-transform duration-500">→</span>
            </span>
          </button>
          
          <button
            className="btn-smooth group bg-gradient-to-r from-purple-700/90 to-black/90 hover:from-purple-800 hover:to-black text-white px-8 py-4 rounded-2xl font-semibold shadow-2xl hover:shadow-purple-500/40 backdrop-blur-xl border border-purple-400/30"
            onClick={() => navigate('/auth')}
          >
            <span className="flex items-center gap-2">
              <span>Get Started</span>
              <span className="group-hover:scale-110 transition-transform duration-500">🚀</span>
            </span>
          </button>
        </div>
      </section>

      {/* Cards Section */}
      <section ref={cardsRef} className="py-32 px-4 relative z-10">
        <div className="max-w-7xl mx-auto">
          <div className="text-center mb-20">
            <h2 className="text-4xl md:text-6xl font-bold mb-6 bg-gradient-to-r from-white via-purple-400 to-purple-600 bg-clip-text text-transparent leading-relaxed pb-2">
              Core Security Features
            </h2>
            <p className="text-xl text-gray-300 max-w-3xl mx-auto">
              Comprehensive cybersecurity solutions powered by advanced AI and machine learning
            </p>
          </div>
          
          <div className="swiper-cards">
            <SwiperStyleCards />
          </div>
        </div>
      </section>

      {/* Circular Tools Section */}
      <section ref={toolsCircleRef} className="py-32 px-4 relative z-10">
        <div className="max-w-6xl mx-auto">
          <div className="text-center mb-20">
            <h2 className="text-4xl md:text-5xl font-bold mb-8 bg-gradient-to-r from-white via-purple-400 to-purple-600 bg-clip-text text-transparent leading-relaxed pb-2">
              Major Security Tools
            </h2>
            <p className="text-xl text-gray-300 max-w-2xl mx-auto">
              Professional-grade security tools working in perfect harmony
            </p>
          </div>

          <div className="relative w-[500px] h-[500px] mx-auto">
            {/* Rotating Container */}
            <div ref={circleContainerRef} className="absolute inset-0 w-full h-full">
              {majorTools.map((tool, index) => {
                const angle = (index / majorTools.length) * 2 * Math.PI - Math.PI / 2;
                const radius = 200;
                const x = Math.cos(angle) * radius;
                const y = Math.sin(angle) * radius;
                
                return (
                  <div
                    key={index}
                    className="circle-tool absolute w-24 h-24 rounded-full bg-black/80 backdrop-blur-xl border-2 border-purple-500/50 flex flex-col items-center justify-center hover:border-purple-300/80 hover:shadow-xl hover:shadow-purple-500/40 cursor-pointer group"
                    style={{
                      left: `calc(50% + ${x}px - 3rem)`,
                      top: `calc(50% + ${y}px - 3rem)`,
                    }}
                  >
                    <div className={`text-3xl mb-1 ${tool.color} group-hover:scale-125 transition-transform duration-600`}>
                      {tool.icon}
                    </div>
                    
                    <div className="absolute -bottom-16 left-1/2 transform -translate-x-1/2 opacity-0 group-hover:opacity-100 transition-all duration-600 bg-black/95 backdrop-blur-xl px-4 py-2 rounded-xl border border-purple-500/40 whitespace-nowrap z-10 shadow-xl">
                      <div className="text-xs font-semibold text-white">{tool.name}</div>
                    </div>
                  </div>
                );
              })}
            </div>
            
            {/* Center Shield Icon - Completely Error-Free */}
            <CenterShieldIcon />
          </div>
        </div>
      </section>

      {/* Tools Arsenal */}
      <section ref={toolsRef} className="py-32 px-4 relative z-10">
        <div className="max-w-7xl mx-auto">
          <div className="text-center mb-20">
            <h2 className="text-4xl md:text-5xl font-bold mb-8 bg-gradient-to-r from-white via-purple-400 to-purple-600 bg-clip-text text-transparent leading-relaxed pb-2">
              Complete Security Arsenal
            </h2>
            <p className="text-xl text-gray-300 max-w-4xl mx-auto">
              {backendTools.length} professional-grade tools providing comprehensive cybersecurity coverage
            </p>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-5 gap-8 max-w-6xl mx-auto">
            {backendTools.map((tool, index) => (
              <div
                key={index}
                className="tool-item group bg-black/60 backdrop-blur-xl border border-purple-500/40 rounded-3xl p-6 hover:border-purple-300/70 hover:shadow-xl hover:shadow-purple-500/30 cursor-pointer hover:bg-purple-900/20 relative overflow-hidden"
              >
                <div className="absolute inset-0 bg-gradient-to-br from-purple-600/10 to-black opacity-0 group-hover:opacity-100 transition-all duration-700 rounded-3xl"></div>
                
                <div className="relative z-10 text-center">
                  <div className={`text-4xl mb-4 transform group-hover:scale-125 group-hover:rotate-3 transition-all duration-600 ${tool.color}`}>
                    {tool.icon}
                  </div>
                  
                  <div className={`font-bold text-sm mb-2 ${tool.color} group-hover:text-white transition-all duration-600`}>
                    {tool.name}
                  </div>
                  
                  <div className="text-xs text-purple-300 mb-3 font-medium">
                    {tool.category}
                  </div>
                  
                  <div className="text-xs text-gray-500 group-hover:text-gray-200 transition-all duration-600 opacity-0 group-hover:opacity-100 max-h-0 group-hover:max-h-24 overflow-hidden">
                    {tool.description}
                  </div>
                </div>
              </div>
            ))}
          </div>

          <div className="mt-20 text-center">
            <div className="grid grid-cols-2 md:grid-cols-4 gap-8 max-w-5xl mx-auto">
              <div className="bg-black/40 backdrop-blur-xl rounded-2xl p-8 border border-purple-500/40 hover:border-purple-400/60 transition-all duration-700 hover:scale-105">
                <div className="text-4xl font-bold text-purple-400 mb-3">{backendTools.length}</div>
                <div className="text-gray-300 text-sm font-medium">Security Tools</div>
              </div>
              <div className="bg-black/40 backdrop-blur-xl rounded-2xl p-8 border border-purple-600/40 hover:border-purple-500/60 transition-all duration-700 hover:scale-105">
                <div className="text-4xl font-bold text-purple-500 mb-3">6</div>
                <div className="text-gray-300 text-sm font-medium">Categories</div>
              </div>
              <div className="bg-black/40 backdrop-blur-xl rounded-2xl p-8 border border-purple-700/40 hover:border-purple-600/60 transition-all duration-700 hover:scale-105">
                <div className="text-4xl font-bold text-purple-600 mb-3">24/7</div>
                <div className="text-gray-300 text-sm font-medium">Monitoring</div>
              </div>
              <div className="bg-black/40 backdrop-blur-xl rounded-2xl p-8 border border-purple-800/40 hover:border-purple-700/60 transition-all duration-700 hover:scale-105">
                <div className="text-4xl font-bold text-purple-700 mb-3">AI</div>
                <div className="text-gray-300 text-sm font-medium">Powered</div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="py-16 text-center relative z-10">
        <div className="max-w-4xl mx-auto px-4">
          <div className="bg-gradient-to-r from-purple-900/60 to-black/80 border border-purple-500/50 rounded-3xl px-10 py-8 inline-block backdrop-blur-xl hover:border-purple-400/70 transition-all duration-700 shadow-xl hover:scale-105">
            <span className="text-gray-200 text-xl">
              Professional Vulnerability Scanning Platform by{' '}
              <span className="font-bold text-white bg-gradient-to-r from-purple-400 to-purple-600 bg-clip-text text-transparent leading-relaxed pb-1">
                CYBERGUARDIAN
              </span>
            </span>
          </div>
          <div className="mt-10 text-gray-400 text-sm">
            © 2025 CYBERGUARDIAN. Advanced Cybersecurity Solutions for Enterprise.
          </div>
        </div>
      </footer>
    </div>
  );
};

export default LandingPage;
