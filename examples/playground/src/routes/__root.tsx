import { HeadContent, Outlet, createRootRoute } from "@tanstack/react-router";
import { PlaygroundApp } from "@/components/playground/PlaygroundApp";

export const Route = createRootRoute({
  component: RootLayout,
});

function RootLayout() {
  return (
    <>
      <HeadContent />
      <PlaygroundApp>
        <Outlet />
      </PlaygroundApp>
    </>
  );
}
