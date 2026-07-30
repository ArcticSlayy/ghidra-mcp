package com.xebyte.core;

import ghidra.framework.main.AppInfo;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectData;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.model.ToolManager;
import ghidra.framework.plugintool.PluginTool;
import ghidra.app.services.ProgramManager;
import ghidra.program.model.listing.Program;
import junit.framework.TestCase;
import org.mockito.MockedStatic;

import java.lang.reflect.Field;
import java.util.List;
import java.util.Map;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;

/** Regression coverage for the project source used by /mcp/instance_info. */
public class ServerManagerInstanceInfoProjectTest extends TestCase {

    public void testResolveActiveProjectPrefersTheActiveToolProject() {
        PluginTool activeTool = mock(PluginTool.class);
        Project toolProject = mock(Project.class);
        when(activeTool.getProject()).thenReturn(toolProject);

        try (MockedStatic<AppInfo> appInfo = mockStatic(AppInfo.class)) {
            appInfo.when(AppInfo::getActiveProject).thenReturn(mock(Project.class));

            assertSame(toolProject, ServerManager.resolveActiveProject(activeTool));
            appInfo.verifyNoInteractions();
        }
    }

    public void testResolveActiveProjectFallsBackToAppInfoForFrontEndTool() {
        PluginTool frontEndTool = mock(PluginTool.class);
        Project appProject = mock(Project.class);
        when(frontEndTool.getProject()).thenReturn(null);

        try (MockedStatic<AppInfo> appInfo = mockStatic(AppInfo.class)) {
            appInfo.when(AppInfo::getActiveProject).thenReturn(appProject);

            assertSame(appProject, ServerManager.resolveActiveProject(frontEndTool));
        }
    }

    public void testResolveActiveProjectAllowsNoProjectInHeadlessState() {
        try (MockedStatic<AppInfo> appInfo = mockStatic(AppInfo.class)) {
            appInfo.when(AppInfo::getActiveProject).thenReturn(null);

            assertNull(ServerManager.resolveActiveProject(null));
        }
    }

    public void testInstanceInfoUsesAppInfoProjectForInventoryAndOpenState()
            throws Exception {
        PluginTool frontEndTool = mock(PluginTool.class);
        when(frontEndTool.getProject()).thenReturn(null);

        Project project = mock(Project.class);
        when(project.getName()).thenReturn("GhidraMCP-Qualification");
        ProjectLocator locator = mock(ProjectLocator.class);
        when(locator.toString()).thenReturn("C:/qualification/GhidraMCP-Qualification.gpr");
        when(project.getProjectLocator()).thenReturn(locator);

        DomainFile programFile = mock(DomainFile.class);
        when(programFile.getName()).thenReturn("fixture.exe");
        when(programFile.getPathname()).thenReturn("/fixture.exe");
        DomainFolder root = mock(DomainFolder.class);
        when(root.getFiles()).thenReturn(new DomainFile[] { programFile });
        when(root.getFolders()).thenReturn(new DomainFolder[0]);
        ProjectData projectData = mock(ProjectData.class);
        when(projectData.getRootFolder()).thenReturn(root);
        when(project.getProjectData()).thenReturn(projectData);

        Program openProgram = mock(Program.class);
        when(openProgram.getDomainFile()).thenReturn(programFile);
        ProgramManager programManager = mock(ProgramManager.class);
        when(programManager.getAllOpenPrograms()).thenReturn(new Program[] { openProgram });
        PluginTool codeBrowser = mock(PluginTool.class);
        when(codeBrowser.getService(ProgramManager.class)).thenReturn(programManager);
        ToolManager toolManager = mock(ToolManager.class);
        when(toolManager.getRunningTools()).thenReturn(new PluginTool[] { codeBrowser });
        when(project.getToolManager()).thenReturn(toolManager);

        MultiToolProgramProvider provider = mock(MultiToolProgramProvider.class);
        when(provider.getActiveTool()).thenReturn(frontEndTool);
        ServerManager manager = ServerManager.getInstance();
        Field providerField = ServerManager.class.getDeclaredField("programProvider");
        providerField.setAccessible(true);
        Object previousProvider = providerField.get(manager);
        try (MockedStatic<AppInfo> appInfo = mockStatic(AppInfo.class)) {
            providerField.set(manager, provider);
            appInfo.when(AppInfo::getActiveProject).thenReturn(project);

            Map<String, Object> info = manager.buildInstanceInfo();

            assertEquals("GhidraMCP-Qualification", info.get("project"));
            assertEquals("C:/qualification/GhidraMCP-Qualification.gpr", info.get("project_path"));
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> programs = (List<Map<String, Object>>) info.get("programs");
            assertEquals(1, programs.size());
            assertEquals("/fixture.exe", programs.get(0).get("path"));
            assertEquals(Boolean.TRUE, programs.get(0).get("open"));
        } finally {
            providerField.set(manager, previousProvider);
        }
    }
}
